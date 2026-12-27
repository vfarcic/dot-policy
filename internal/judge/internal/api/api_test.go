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

package api

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/vfarcic/dot-policy/internal/judge"
)

const (
	keyEnv = "TEST_API_KEY"
	key    = "test-key-value"

	exampleURL = "https://example.com"
)

func TestNew(t *testing.T) {
	for _, url := range []string{"", "api.example.com", "ftp://example.com", "https://user:pw@example.com", "https://example.com?key=x", "http://\x00"} {
		_, err := New(Config{URL: url, KeyEnv: keyEnv, Timeout: time.Second})
		if err == nil {
			t.Errorf("%q was accepted", url)
		} else if strings.Contains(err.Error(), "pw") {
			t.Errorf("the error repeats credentials: %v", err)
		}
	}
	if _, err := New(Config{URL: exampleURL, KeyEnv: keyEnv}); err == nil {
		t.Error("no timeout was accepted")
	}
	if c, err := New(Config{URL: "https://example.com/v1/", Path: "/x", KeyEnv: keyEnv, Timeout: time.Second}); err != nil || c.URL() != "https://example.com/v1/x" || c.HasKey() {
		t.Errorf("got %v, %v", c, err)
	}
}

func TestPlainHTTP(t *testing.T) {
	config := Config{URL: "http://llm.internal", KeyEnv: keyEnv, Timeout: time.Second}
	if c, err := New(config); err != nil || !c.Unencrypted() {
		t.Errorf("rejected without a key, or not reported: %v", err)
	}
	if c, err := New(Config{URL: "https://llm.internal", KeyEnv: keyEnv, Timeout: time.Second}); err != nil || c.Unencrypted() {
		t.Errorf("https is reported as unencrypted: %v", err)
	}
	t.Setenv(keyEnv, key)
	if _, err := New(config); err == nil || strings.Contains(err.Error(), key) || !strings.Contains(err.Error(), keyEnv) {
		t.Errorf("err = %v", err)
	}
	config.URL = "HTTP://llm.internal"
	if _, err := New(config); err == nil {
		t.Error("an uppercase scheme was accepted")
	}
	config.AllowHTTP = true
	if _, err := New(config); err != nil {
		t.Errorf("rejected although allowed: %v", err)
	}
}

// TestRetry checks what is repeated, and that it stays within the timeout.
func TestRetry(t *testing.T) {
	tests := map[string]struct {
		statuses   []int
		retryAfter string
		slow       time.Duration // for the first answer
		requests   int
		want       judge.Reason // empty means success
		took       time.Duration
	}{
		"limited":              {[]int{429, 200}, "", 0, 1, judge.ReasonRateLimited, 0},
		"failed once":          {[]int{503, 200}, "", 0, 2, "", retryDelay},
		"failed twice":         {[]int{500, 502, 200}, "", 0, 2, judge.ReasonUnavailable, retryDelay},
		"the server says when": {[]int{429, 200}, "3", 0, 2, "", 3 * time.Second},
		"another failure":      {[]int{503, 401}, "", 0, 2, judge.ReasonRejected, retryDelay},
		"right away":           {[]int{429, 200}, "0", 0, 2, "", retryDelay},
		"odd header":           {[]int{429, 200}, "soon", 0, 1, judge.ReasonRateLimited, 0},
		"failed, odd header":   {[]int{503, 200}, "soon", 0, 2, "", retryDelay},
		"failed, says when":    {[]int{503, 200}, "3", 0, 2, "", 3 * time.Second},
		"too late":             {[]int{429, 200}, "10", 0, 1, judge.ReasonRateLimited, 0},
		"limited twice":        {[]int{429, 429, 200}, "1", 0, 2, judge.ReasonRateLimited, time.Second},
		"limited, then down":   {[]int{429, 503}, "1", 0, 2, judge.ReasonUnavailable, time.Second},
		"no time":              {[]int{503, 200}, "", 6 * time.Second, 1, judge.ReasonUnavailable, 6 * time.Second},
		"not worth it":         {[]int{400, 200}, "", 0, 1, judge.ReasonRejected, 0},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				requests := 0
				client, err := New(Config{
					URL: exampleURL, KeyEnv: keyEnv, Timeout: 10 * time.Second,
					Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
						if body, _ := io.ReadAll(r.Body); string(body) != `"sent"` {
							t.Errorf("request %d has the body %q", requests, body)
						}
						if requests == 0 {
							time.Sleep(tt.slow)
						}
						recorder := httptest.NewRecorder()
						recorder.Header().Set("Retry-After", tt.retryAfter)
						recorder.WriteHeader(tt.statuses[requests])
						_, _ = recorder.WriteString(`{}`)
						requests++
						return recorder.Result(), nil
					}),
				})
				if err != nil {
					t.Fatal(err)
				}
				started := time.Now()
				var into map[string]any
				err = client.Post(t.Context(), "sent", &into)
				if tt.want != "" {
					checkReason(t, err, tt.want)
				} else if err != nil {
					t.Error(err)
				}
				if requests != tt.requests || time.Since(started) != tt.took {
					t.Errorf("%d requests in %v, want %d in %v", requests, time.Since(started), tt.requests, tt.took)
				}
			})
		})
	}
}

// TestLimitThenTimeout: when a rate limit leaves too little time for the second attempt,
// the limit is the reason. Whoever uses up the quota could otherwise cause an outage.
func TestLimitThenTimeout(t *testing.T) {
	for status, want := range map[int]judge.Reason{429: judge.ReasonRateLimited, 503: judge.ReasonTimeout} {
		synctest.Test(t, func(t *testing.T) {
			requests := 0
			client, err := New(Config{URL: exampleURL, KeyEnv: keyEnv, Timeout: 10 * time.Second,
				Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
					if requests++; requests > 1 {
						<-r.Context().Done()
						return nil, r.Context().Err()
					}
					recorder := httptest.NewRecorder()
					recorder.Header().Set("Retry-After", "9")
					recorder.WriteHeader(status)
					return recorder.Result(), nil
				})})
			if err != nil {
				t.Fatal(err)
			}
			var into map[string]any
			checkReason(t, client.Post(t.Context(), "sent", &into), want)
			if requests != 2 {
				t.Errorf("%d requests", requests)
			}
		})
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func post(t *testing.T, ctx context.Context, timeout time.Duration, handler http.HandlerFunc) error {
	t.Helper()
	t.Setenv(keyEnv, key+"\n")
	server := httptest.NewServer(handler)
	defer server.Close()
	client, err := New(Config{URL: server.URL, Path: "/x", KeyEnv: keyEnv, AllowHTTP: true, Timeout: timeout})
	if err != nil {
		t.Fatal(err)
	}
	if text := fmt.Sprintf("%v %+v %#v", client, client, *client); strings.Contains(text, key) {
		t.Errorf("printing the client shows the key: %s", text)
	}
	var into map[string]any
	err = client.Post(ctx, map[string]string{"manifest": "sent"}, &into)
	if err != nil && (strings.Contains(err.Error(), key) || strings.Contains(err.Error(), "sent")) {
		t.Errorf("the error repeats the key or the request: %v", err)
	}
	return err
}

func TestPost(t *testing.T) {
	if err := post(t, t.Context(), time.Minute, func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer "+key {
			t.Errorf("Authorization = %q", got)
		}
		_, _ = w.Write([]byte(`{}`))
	}); err != nil {
		t.Error(err)
	}

	const filtered = "content filter"
	echo := `, "message": "bad key ` + key + `, input sent"`
	tests := map[string]struct {
		status int
		body   string
		want   judge.Reason // empty means ErrTooLarge
		text   string
	}{
		"unauthorized":     {401, `{"error": {"code": "invalid_api_key"` + echo + `}}`, judge.ReasonRejected, "401 and code invalid_api_key"},
		"odd code":         {400, `{"error": {"code": "` + key + `"}}`, judge.ReasonRejected, "400"},
		"numeric code":     {400, `{"error": {"code": 400` + echo + `}}`, judge.ReasonRejected, "400"},
		"Jev validation":   {422, `{"detail": [{"input": "sent"}]}`, judge.ReasonRejected, "422"},
		"filtered":         {400, `{"error": {"code": "content_filter"` + echo + `}}`, judge.ReasonRefused, filtered},
		"policy":           {400, `{"error": {"code": "content_policy_violation"` + echo + `}}`, judge.ReasonRefused, filtered},
		"invalid prompt":   {400, `{"error": {"code": "invalid_prompt"` + echo + `}}`, judge.ReasonRefused, filtered},
		"filter as a type": {400, `{"error": {"type": "content_filter", "code": null` + echo + `}}`, judge.ReasonRefused, filtered},
		"rate limit":       {429, ``, judge.ReasonRateLimited, "429"},
		"OpenAI's limit":   {429, `{"error": {"code": "rate_limit_exceeded", "type": "tokens"` + echo + `}}`, judge.ReasonRateLimited, "code rate_limit_exceeded"},
		"too fast":         {429, `{"error": {"code": "slow_down", "type": "rate_limit_error"}}`, judge.ReasonRateLimited, "429"},
		"only the message": {429, `{"error": {"message": "insufficient_quota"}}`, judge.ReasonRateLimited, "429"},
		"no credit":        {429, `{"error": {"code": "credit_balance_exhausted"` + echo + `}}`, judge.ReasonUnavailable, "code credit_balance_exhausted"},
		"no credit, type":  {429, `{"error": {"type": "insufficient_quota", "code": null}}`, judge.ReasonUnavailable, "429"},
		"spending limit":   {429, `{"error": {"code": "project_spend_limit_exceeded"}}`, judge.ReasonUnavailable, "429"},
		"overloaded":       {529, `<html>`, judge.ReasonUnavailable, "529"},
		"redirect":         {307, ``, judge.ReasonRejected, "307"},
		"not JSON":         {200, `sent ` + key, judge.ReasonInvalidAnswer, "JSON"},
		"cut off":          {200, `{"a":`, judge.ReasonInvalidAnswer, "JSON"},
		"too long":         {200, `{"a":"` + strings.Repeat("x", maxResponse) + `"}`, judge.ReasonInvalidAnswer, "too long"},
		"payload":          {413, ``, "", ""},
		"Jev, too big":     {400, `{"detail": "max_tokens_exceeded"}`, "", ""},
		"OpenAI, too big":  {400, `{"error": {"code": "context_length_exceeded"}}`, "", ""},
		"others, too big":  {400, `{"message": "This model's maximum context length is 8192"}`, "", ""},
		"only a 400 is it": {500, `{"message": "maximum context length"}`, judge.ReasonUnavailable, "500"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			requests := 0
			err := post(t, t.Context(), time.Minute, func(w http.ResponseWriter, _ *http.Request) {
				requests++
				w.Header().Set("Location", "/elsewhere")
				w.WriteHeader(tt.status)
				_, _ = w.Write([]byte(tt.body))
			})
			want := 1
			if tt.want == judge.ReasonUnavailable && tt.status != http.StatusTooManyRequests {
				want = 2 // see TestRetry
			}
			if requests != want {
				t.Errorf("%d requests, want %d", requests, want)
			}
			if tt.want == "" {
				if !errors.Is(err, judge.ErrTooLarge) {
					t.Errorf("err = %v, want ErrTooLarge", err)
				}
				return
			}
			checkReason(t, err, tt.want)
			if err != nil && !strings.HasSuffix(err.Error(), tt.text) && !strings.Contains(err.Error(), tt.text) {
				t.Errorf("err = %v, want it to say %q", err, tt.text)
			}
		})
	}
}

func checkReason(t *testing.T, err error, want judge.Reason) {
	t.Helper()
	judgeError, ok := errors.AsType[*judge.Error](err)
	if !ok || judgeError.Reason != want {
		t.Errorf("err = %#v, want reason %s", err, want)
	}
}

func TestNoAnswer(t *testing.T) {
	hang := func(_ http.ResponseWriter, r *http.Request) {
		_, _ = r.Body.Read(make([]byte, 1000)) // lets the server notice that the client is gone
		<-r.Context().Done()
	}
	checkReason(t, post(t, t.Context(), 20*time.Millisecond, hang), judge.ReasonTimeout)
	checkReason(t, post(t, t.Context(), 20*time.Millisecond, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"a":`))
		w.(http.Flusher).Flush()
		hang(w, r)
	}), judge.ReasonTimeout)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	checkReason(t, post(t, ctx, time.Minute, hang), judge.ReasonCanceled)

	server := httptest.NewServer(nil)
	server.Close()
	client, err := New(Config{URL: server.URL, KeyEnv: keyEnv, AllowHTTP: true, Timeout: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	checkReason(t, client.Post(t.Context(), nil, nil), judge.ReasonUnavailable)
}
