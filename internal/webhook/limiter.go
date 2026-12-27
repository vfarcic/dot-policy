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

	"golang.org/x/time/rate"
	admissionv1 "k8s.io/api/admission/v1"

	"github.com/vfarcic/dot-policy/internal/match"
)

// maxShares is the number of shares from which unused ones are removed.
const maxShares = 1000

// limiter gives everyone a share of the judges, so that nobody can keep the others'
// manifests from being judged or run up the bill.
type limiter struct {
	concurrency int
	rate        rate.Limit
	burst       int

	mu     sync.Mutex
	shares map[string]*share
}

type share struct {
	slots  chan struct{}
	bucket *rate.Limiter
	users  int // guarded by limiter.mu
}

func newLimiter(concurrency int, perSecond float64, burst int) *limiter {
	return &limiter{concurrency: concurrency, rate: rate.Limit(perSecond), burst: burst, shares: map[string]*share{}}
}

// shareOf returns whose share a request counts against. Whoever can create service
// accounts in a namespace could otherwise have any number of shares. Kubernetes'
// controllers work for everyone, so what they create counts for its namespace.
func shareOf(request *admissionv1.AdmissionRequest) string {
	const serviceAccount = "system:serviceaccount:"
	username := request.UserInfo.Username
	if match.IsKubernetes(username) {
		return "namespace " + request.Namespace
	}
	if account, ok := strings.CutPrefix(username, serviceAccount); ok {
		namespace, _, _ := strings.Cut(account, ":")
		return "service accounts of " + namespace
	}
	return "user " + username
}

// acquire waits until one more request may be worked on. It returns nil if ctx ends
// first. The caller has to call release.
func (l *limiter) acquire(ctx context.Context, key string) *share {
	l.mu.Lock()
	s, ok := l.shares[key]
	if !ok {
		if len(l.shares) >= maxShares {
			l.sweep()
		}
		s = &share{slots: make(chan struct{}, l.concurrency), bucket: rate.NewLimiter(l.rate, l.burst)}
		l.shares[key] = s
	}
	s.users++
	l.mu.Unlock()
	select {
	case s.slots <- struct{}{}:
		return s
	case <-ctx.Done():
		l.leave(s)
		return nil
	}
}

func (l *limiter) release(s *share) {
	<-s.slots
	l.leave(s)
}

func (l *limiter) leave(s *share) {
	l.mu.Lock()
	defer l.mu.Unlock()
	s.users--
}

// sweep removes the shares that are as good as new.
func (l *limiter) sweep() {
	for key, s := range l.shares {
		if s.users == 0 && s.bucket.Tokens() >= float64(l.burst) {
			delete(l.shares, key)
		}
	}
}
