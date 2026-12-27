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

package audit

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const (
	// The entries in the Secret.
	keyEntry   = "audit-key"
	usageEntry = "audit-judgments"

	keyBytes = 32
	// day is the time the daily limit is for.
	day = 24 * time.Hour
)

// State is what audit keeps where users of the cluster can't change it: the key for its
// seals, and how many judgments it caused lately. It lives in the Secret of the
// webhook's certificate, the only one that the manager may read and update.
type State struct {
	client client.Client
	secret client.ObjectKey

	mu     sync.Mutex
	memory map[string][]byte // without a Secret
}

// NewState keeps the state in an existing Secret. The client must not have a cache. If
// the key has no name or namespace, as outside a cluster, the state ends with the
// process, and everything is judged again after a restart.
func NewState(c client.Client, secret client.ObjectKey) *State {
	if secret.Name == "" || secret.Namespace == "" {
		return &State{memory: map[string][]byte{}}
	}
	return &State{client: c, secret: secret}
}

// Lasting reports whether the state survives a restart.
func (s *State) Lasting() bool { return s.memory == nil }

// update calls change with the entries, again if somebody else was faster, and stores
// them if it returns true.
func (s *State) update(ctx context.Context, change func(entries map[string][]byte) bool) error {
	if !s.Lasting() {
		s.mu.Lock()
		defer s.mu.Unlock()
		change(s.memory)
		return nil
	}
	err := retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		secret := &corev1.Secret{}
		if err := s.client.Get(ctx, s.secret, secret); err != nil {
			return err
		}
		if secret.Data == nil {
			secret.Data = map[string][]byte{}
		}
		if !change(secret.Data) {
			return nil
		}
		return s.client.Update(ctx, secret)
	})
	if err != nil {
		return fmt.Errorf("the Secret %s, which holds audit's key and its count of judgments: %w", s.secret, err)
	}
	return nil
}

// key returns the key for the seals. The first call ever makes it.
func (s *State) key(ctx context.Context) ([]byte, error) {
	var key []byte
	err := s.update(ctx, func(entries map[string][]byte) bool {
		if key = entries[keyEntry]; len(key) >= keyBytes {
			return false
		}
		key = make([]byte, keyBytes)
		_, _ = rand.Read(key) // never fails
		entries[keyEntry] = key
		return true
	})
	if err != nil {
		return nil, err
	}
	return key, nil
}

// usage counts the judgments of a day, which starts with the first one.
type usage struct {
	Since     time.Time `json:"since"`
	Judgments int       `json:"judgments"`
}

func (u usage) ends() time.Time { return u.Since.Add(day) }

func readUsage(entries map[string][]byte, now time.Time) usage {
	var u usage
	if json.Unmarshal(entries[usageEntry], &u) != nil || !now.Before(u.ends()) || u.Judgments < 0 {
		return usage{Since: now}
	}
	if u.Since.After(now) { // the clock was wrong
		u.Since = now
	}
	return u
}

// take counts up to want judgments before they happen, so that a restart can't make
// them free, and returns how many the limit allows.
func (s *State) take(ctx context.Context, want, limit int, now time.Time) (granted int, u usage, err error) {
	err = s.update(ctx, func(entries map[string][]byte) bool {
		u = readUsage(entries, now)
		granted = max(0, min(want, limit-u.Judgments))
		return granted > 0 && writeUsage(entries, &u, granted)
	})
	if err != nil {
		granted = 0
	}
	return granted, u, err
}

// giveBack returns judgments that were taken but didn't happen.
func (s *State) giveBack(ctx context.Context, judgments int, now time.Time) (u usage, err error) {
	err = s.update(ctx, func(entries map[string][]byte) bool {
		u = readUsage(entries, now)
		back := min(judgments, u.Judgments)
		return back > 0 && writeUsage(entries, &u, -back)
	})
	return u, err
}

func writeUsage(entries map[string][]byte, u *usage, change int) bool {
	u.Judgments += change
	data, err := json.Marshal(u)
	if err != nil {
		return false
	}
	entries[usageEntry] = data
	return true
}
