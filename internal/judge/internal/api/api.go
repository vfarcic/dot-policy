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

// Package api makes the HTTP calls of the judges. Its errors never contain API
// keys or what a server replied: replies can repeat the request.
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/vfarcic/dot-policy/internal/judge"
)

const maxResponse = 4 << 20 // bytes

// Client sends JSON to one server.
type Client struct {
	url     string
	host    string
	timeout time.Duration
	http    *http.Client
	// key is a function because fmt would print a string field, even of a struct
	// inside another one.
	key func() string
}

// Config configures a Client.
type Config struct {
	URL  string // without Path
	Path string
	// KeyEnv names the environment variable that holds the API key. Without a key,
	// requests carry no Authorization header.
	KeyEnv string
	// AllowHTTP accepts an http URL although there is an API key. The key and the
	// manifests are then sent unencrypted.
	AllowHTTP bool
	// Timeout limits a request, including its retry.
	Timeout   time.Duration
	Transport http.RoundTripper // optional
}

// New returns a client.
func New(config Config) (*Client, error) {
	u, err := url.Parse(config.URL)
	if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Host == "" {
		return nil, errors.New("the judge's URL must be an http or https URL")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("the judge's URL must not contain credentials, a query or a fragment")
	}
	if config.Timeout <= 0 {
		return nil, errors.New("the judge's timeout must be positive")
	}
	key := strings.TrimSpace(os.Getenv(config.KeyEnv))
	if key != "" && u.Scheme != "https" && !config.AllowHTTP {
		return nil, fmt.Errorf("the judge's URL must be https, because %s is set and would be sent unencrypted; "+
			"for a model inside the cluster, http can be allowed", config.KeyEnv)
	}
	return &Client{
		url:     strings.TrimSuffix(u.String(), "/") + config.Path,
		host:    u.Host,
		timeout: config.Timeout,
		http: &http.Client{
			Transport: config.Transport,
			// A redirect could send the manifest somewhere else.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		key: func() string { return key },
	}, nil
}

// HasKey reports whether an API key was found.
func (c *Client) HasKey() bool { return c.key() != "" }

// Unencrypted reports whether requests go over plain http.
func (c *Client) Unencrypted() bool { return strings.HasPrefix(c.url, "http://") }

// URL returns the address requests go to.
func (c *Client) URL() string { return c.url }

// RemoveKey removes the API key from text a server returned.
func (c *Client) RemoveKey(text string) string {
	if !c.HasKey() {
		return text
	}
	return strings.ReplaceAll(text, c.key(), "<redacted>")
}

// retryDelay is how long to wait before a retry if the server doesn't say.
const retryDelay = 500 * time.Millisecond

// Post sends request as JSON and decodes the answer into response. It returns
// judge.ErrTooLarge or a *judge.Error. A server that fails (HTTP status 5xx) is asked once
// more, if there is time for it. One whose rate limit is reached (429) only if it says when:
// limits are per minute, so a second attempt at once would rarely help, and it may count too.
func (c *Client) Post(ctx context.Context, request, response any) error {
	body, err := json.Marshal(request)
	if err != nil {
		return &judge.Error{Reason: judge.ReasonInternal, Message: "the request couldn't be encoded"}
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	started := time.Now()
	retryAfter, err := c.try(ctx, body, response)
	if retryAfter == 0 {
		return err
	}
	// The second attempt will likely take as long as the first.
	deadline, _ := ctx.Deadline()
	if time.Until(deadline) <= retryAfter+time.Since(started) {
		return err
	}
	timer := time.NewTimer(retryAfter)
	defer timer.Stop()
	select {
	case <-timer.C:
		_, again := c.try(ctx, body, response)
		if isReason(err, judge.ReasonRateLimited) && isReason(again, judge.ReasonTimeout) {
			return err // the limit took the time, not the server
		}
		return again
	case <-ctx.Done():
	}
	return err
}

func isReason(err error, reason judge.Reason) bool {
	judgeError, ok := errors.AsType[*judge.Error](err)
	return ok && judgeError.Reason == reason
}

// try sends the request once. retryAfter is 0 if there is no point in repeating it.
func (c *Client) try(ctx context.Context, body []byte, response any) (retryAfter time.Duration, err error) {
	httpRequest, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(body))
	if err != nil {
		return 0, &judge.Error{Reason: judge.ReasonInternal, Message: "the request couldn't be created"}
	}
	httpRequest.Header.Set("Content-Type", "application/json")
	if c.HasKey() {
		httpRequest.Header.Set("Authorization", "Bearer "+c.key())
	}
	httpResponse, err := c.http.Do(httpRequest)
	if err != nil {
		return 0, c.transportError(err)
	}
	defer func() { _ = httpResponse.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(httpResponse.Body, maxResponse+1))
	if err != nil {
		return 0, c.transportError(err)
	}
	status := httpResponse.StatusCode
	seconds, noTime := strconv.ParseUint(httpResponse.Header.Get("Retry-After"), 10, 16)
	if status == http.StatusTooManyRequests && noTime == nil || status >= 500 {
		retryAfter = max(retryDelay, time.Duration(seconds)*time.Second)
	}
	if status != http.StatusOK {
		err := c.statusError(status, data)
		if status == http.StatusTooManyRequests && !isReason(err, judge.ReasonRateLimited) {
			retryAfter = 0 // waiting brings no credit
		}
		return retryAfter, err
	}
	if len(data) > maxResponse {
		return 0, Invalid("the answer is too long")
	}
	if json.Unmarshal(data, response) != nil {
		return 0, Invalid("the answer isn't the expected JSON")
	}
	return 0, nil
}

// Invalid returns the error for an answer that can't be used.
func Invalid(message string) error {
	return &judge.Error{Reason: judge.ReasonInvalidAnswer, Message: message}
}

func (c *Client) transportError(err error) error {
	switch {
	case errors.Is(err, context.Canceled):
		return &judge.Error{Reason: judge.ReasonCanceled, Message: "the request was canceled"}
	case errors.Is(err, context.DeadlineExceeded):
		return &judge.Error{Reason: judge.ReasonTimeout, Message: fmt.Sprintf("no answer from %s in time", c.host)}
	}
	// url.Error repeats the URL, which adds nothing.
	if urlError, ok := errors.AsType[*url.Error](err); ok {
		err = urlError.Err
	}
	return &judge.Error{
		Reason:  judge.ReasonUnavailable,
		Message: c.RemoveKey(fmt.Sprintf("no answer from %s: %v", c.host, err)),
	}
}

var errorCode = regexp.MustCompile(`^[a-z][a-z_]{0,63}$`)

// tooLong is how servers say that a request exceeds the model's context: Jev,
// OpenAI, and the wording of self-hosted servers, which often send no code.
var tooLong = []string{"max_tokens_exceeded", "context_length_exceeded", "maximum context length", "context size"}

// blocked are the codes for a request that a content filter blocked, as OpenAI and
// Azure send them with HTTP status 400.
var blocked = []string{"content_filter", "content_policy_violation", "invalid_prompt"}

// noCredit are the codes, and the type, with which OpenAI says with HTTP status 429 that
// the account can't pay or has reached a spending limit, see
// https://developers.openai.com/api/docs/guides/rate-limits. That lasts until somebody
// changes the account, so it is an outage. Jev documents no code for it.
var noCredit = []string{
	"insufficient_quota", "credit_balance_exhausted", "billing_not_active", "organization_spend_limit_exceeded",
	"project_spend_limit_exceeded", "api_key_spend_limit_exceeded", "organization_usage_limit_exceeded",
}

func (c *Client) statusError(status int, body []byte) error {
	var reply struct {
		Error struct {
			Code any `json:"code"`
			Type any `json:"type"`
		} `json:"error"`
	}
	// Without the expected JSON, there is no code.
	_ = json.Unmarshal(body, &reply)
	code, _ := reply.Error.Code.(string)
	kind, _ := reply.Error.Type.(string)

	if status == http.StatusRequestEntityTooLarge {
		return judge.ErrTooLarge
	}
	if status == http.StatusBadRequest {
		if slices.Contains(blocked, code) || slices.Contains(blocked, kind) {
			return &judge.Error{Reason: judge.ReasonRefused, Message: "the provider's content filter blocked the request"}
		}
		text := strings.ToLower(string(body))
		for _, phrase := range tooLong {
			if strings.Contains(text, phrase) {
				return judge.ErrTooLarge
			}
		}
	}
	// Only a code made of lowercase words is repeated. Messages can quote the
	// request or part of the API key.
	message := fmt.Sprintf("%s answered with HTTP status %d", c.host, status)
	if errorCode.MatchString(code) {
		message = c.RemoveKey(message + " and code " + code)
	}
	reason := judge.ReasonRejected
	switch {
	case status == http.StatusTooManyRequests && !slices.Contains(noCredit, code) && !slices.Contains(noCredit, kind):
		reason = judge.ReasonRateLimited
	case status == http.StatusTooManyRequests, status == http.StatusRequestTimeout, status >= 500:
		reason = judge.ReasonUnavailable
	}
	return &judge.Error{Reason: reason, Message: message}
}
