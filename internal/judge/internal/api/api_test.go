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
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/vfarcic/dot-policy/internal/judge"
)

const (
	keyEnv = "TEST_API_KEY"
	key    = "test-key-value"
)

func TestNew(t *testing.T) {
	for _, url := range []string{"", "api.example.com", "ftp://example.com", "https://user:pw@example.com", "https://example.com?key=x", "http://\x00"} {
		_, err := New(url, "/x", keyEnv, time.Second, nil)
		if err == nil {
			t.Errorf("%q was accepted", url)
		} else if strings.Contains(err.Error(), "pw") {
			t.Errorf("the error repeats credentials: %v", err)
		}
	}
	if _, err := New("https://example.com", "/x", keyEnv, 0, nil); err == nil {
		t.Error("no timeout was accepted")
	}
	if c, err := New("https://example.com/v1/", "/x", keyEnv, time.Second, nil); err != nil || c.URL() != "https://example.com/v1/x" || c.HasKey() {
		t.Errorf("got %v, %v", c, err)
	}
}

func post(t *testing.T, ctx context.Context, timeout time.Duration, handler http.HandlerFunc) error {
	t.Helper()
	t.Setenv(keyEnv, key+"\n")
	server := httptest.NewServer(handler)
	defer server.Close()
	client, err := New(server.URL, "/x", keyEnv, timeout, nil)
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
		"rate limit":       {429, ``, judge.ReasonUnavailable, "429"},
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
			if requests != 1 {
				t.Errorf("%d requests, want 1", requests)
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
	client, err := New(server.URL, "", keyEnv, time.Minute, nil)
	if err != nil {
		t.Fatal(err)
	}
	checkReason(t, client.Post(t.Context(), nil, nil), judge.ReasonUnavailable)
}
