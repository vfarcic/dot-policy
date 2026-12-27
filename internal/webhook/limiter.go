/*
Copyright The dot-policy Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package webhook

import (
	"context"
	"strings"
	"sync"
	"time"

	admissionv1 "k8s.io/api/admission/v1"

	"github.com/vfarcic/dot-policy/internal/match"
)

const (
	// maxShares is the number of shares from which unused ones are removed.
	maxShares = 1000
	// remembered is how long an unanswered judgment matters: longer than any request.
	remembered = 2 * timeout
)

// limiter gives everyone a share of the judges, so that nobody can keep the others'
// manifests from being judged or run up the bill.
type limiter struct {
	users, serviceAccounts Limits

	mu     sync.Mutex
	shares map[string]*share
}

// Limits are what one share allows.
type Limits struct {
	// Concurrency is the number of manifests that are judged at the same time.
	Concurrency int
	// Rate is the number of judgments per second once the burst is used up.
	Rate  float64
	Burst int
}

type share struct {
	name   string
	slots  chan struct{}
	bucket bucket
	users  int // guarded by limiter.mu

	mu sync.Mutex
	// unanswered are the slots that were taken by judgments that got no answer.
	unanswered []interval
}

type interval struct{ start, end time.Time }

func newLimiter(users, serviceAccounts Limits) *limiter {
	return &limiter{users: users, serviceAccounts: serviceAccounts, shares: map[string]*share{}}
}

// shareOf returns whose share a request counts against, and whether that is a namespace's
// service accounts. Whoever can create service accounts in a namespace could otherwise
// have any number of shares. Kubernetes' controllers work for everyone, so what they
// create counts for its namespace.
func shareOf(request *admissionv1.AdmissionRequest) (name string, serviceAccounts bool) {
	const serviceAccount = "system:serviceaccount:"
	username := request.UserInfo.Username
	if match.IsKubernetes(username) {
		return "namespace " + request.Namespace, false
	}
	if account, ok := strings.CutPrefix(username, serviceAccount); ok {
		namespace, _, _ := strings.Cut(account, ":")
		return "service accounts of " + namespace, true
	}
	return "user " + username, false
}

// join returns the share of a request. The caller has to call leave.
func (l *limiter) join(request *admissionv1.AdmissionRequest) *share {
	name, serviceAccounts := shareOf(request)
	l.mu.Lock()
	defer l.mu.Unlock()
	s, ok := l.shares[name]
	if !ok {
		if len(l.shares) >= maxShares {
			l.sweep()
		}
		limits := l.users
		if serviceAccounts {
			limits = l.serviceAccounts
		}
		s = &share{name: name, slots: make(chan struct{}, limits.Concurrency), bucket: newBucket(limits)}
		l.shares[name] = s
	}
	s.users++
	return s
}

func (l *limiter) leave(s *share) {
	l.mu.Lock()
	defer l.mu.Unlock()
	s.users--
}

// sweep removes the shares that are as good as new.
func (l *limiter) sweep() {
	for name, s := range l.shares {
		if s.users == 0 && s.bucket.full() {
			delete(l.shares, name)
		}
	}
}

// acquire waits until one more manifest may be judged, for a request that came in at
// since. It gives up when ctx ends, or after patience if the judges are the reason for
// the wait.
func (s *share) acquire(ctx context.Context, since time.Time, patience time.Duration) bool {
	timer := time.NewTimer(time.Until(since.Add(patience)))
	defer timer.Stop()
	for {
		select {
		case s.slots <- struct{}{}:
			return true
		case <-ctx.Done():
			return false
		case <-timer.C:
			if s.judgesFail(since) {
				return false
			}
			timer.Reset(patience / 10)
		}
	}
}

// release gives a slot back that was taken at start. unanswered says that a judge didn't
// answer, for a reason that the author of the manifest can't have caused.
func (s *share) release(start time.Time, unanswered bool) {
	<-s.slots
	if !unanswered {
		return
	}
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	kept := s.unanswered[:0]
	for _, i := range s.unanswered {
		if now.Sub(i.end) < remembered {
			kept = append(kept, i)
		}
	}
	// Those that failed at once kept nobody waiting.
	if s.unanswered = kept; now.Sub(start) >= remembered/1000 {
		s.unanswered = append(s.unanswered, interval{start, now})
	}
}

// judgesFail reports whether a request waits since then because the judges don't answer:
// at least half of the time of the share's slots went to judgments without an answer. If
// not, somebody sends more than their share.
//
// This is about one share only, and it only matters for requests that couldn't be judged
// in time. Nobody can keep others' manifests from being judged with it, or use it more
// than somebody whose manifests get no answer from the judges anyway.
func (s *share) judgesFail(since time.Time) bool {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	var lost time.Duration
	for _, i := range s.unanswered {
		if i.start.Before(since) {
			i.start = since
		}
		lost += max(0, i.end.Sub(i.start))
	}
	return lost > 0 && lost >= time.Duration(cap(s.slots))*now.Sub(since)/2
}

// bucket limits the judgments per second. Unlike rate.Limiter it takes back what wasn't
// used: an outage must not use up anybody's share.
type bucket struct {
	mu     sync.Mutex
	limits Limits
	tokens float64
	at     time.Time
}

func newBucket(limits Limits) bucket {
	return bucket{limits: limits, tokens: float64(limits.Burst), at: time.Now()}
}

func (b *bucket) refill() {
	now := time.Now()
	b.tokens = min(float64(b.limits.Burst), b.tokens+now.Sub(b.at).Seconds()*b.limits.Rate)
	b.at = now
}

// take waits for a token. It returns false, at once, if there won't be one before ctx
// ends.
func (b *bucket) take(ctx context.Context) bool {
	for {
		b.mu.Lock()
		b.refill()
		if b.tokens >= 1 {
			b.tokens--
			b.mu.Unlock()
			return true
		}
		wait := time.Duration((1-b.tokens)/b.limits.Rate*float64(time.Second)) + time.Millisecond
		b.mu.Unlock()
		if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < wait || wait < 0 {
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(wait):
		}
	}
}

func (b *bucket) giveBack() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.tokens = min(float64(b.limits.Burst), b.tokens+1)
}

func (b *bucket) full() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.refill()
	return b.tokens >= float64(b.limits.Burst)
}
