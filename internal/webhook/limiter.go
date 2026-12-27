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

// maxShares is the number of shares from which unused ones are removed.
const maxShares = 1000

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
	// warnings are the judgments for warnings.
	warnings chan struct{}
	// users are the requests and the judgments, which can take longer. Guarded by
	// limiter.mu.
	users int
}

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
		s = &share{name: name, slots: make(chan struct{}, limits.Concurrency), bucket: newBucket(limits), warnings: make(chan struct{}, warnPerShare)}
		l.shares[name] = s
	}
	s.users++
	return s
}

// stay is join for a judgment, which can go on without the request.
func (l *limiter) stay(s *share) {
	l.mu.Lock()
	defer l.mu.Unlock()
	s.users++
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

// acquire waits until one more manifest may be judged. It gives up when ctx ends.
func (s *share) acquire(ctx context.Context) bool {
	select {
	case s.slots <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	}
}

func (s *share) release() { <-s.slots }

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

// take waits for a token. It returns false if ctx ends, or at once if there won't be a
// token before the time that until returns.
func (b *bucket) take(ctx context.Context, until func() time.Time) bool {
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
		if time.Until(until()) < wait || wait < 0 {
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(wait):
		}
	}
}

// takeSpare takes a token only if more than half of them are left, so that warnings don't use
// up what enforcement needs.
func (b *bucket) takeSpare() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.refill()
	if b.tokens-1 < float64(b.limits.Burst)/2 {
		return false
	}
	b.tokens--
	return true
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
