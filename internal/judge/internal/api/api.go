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

// New returns a client for baseURL + path. keyEnv names the environment variable
// that holds the API key; without a key, requests carry no Authorization header.
// transport may be nil.
func New(baseURL, path, keyEnv string, timeout time.Duration, transport http.RoundTripper) (*Client, error) {
	u, err := url.Parse(baseURL)
	if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Host == "" {
		return nil, errors.New("the judge's URL must be an http or https URL")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("the judge's URL must not contain credentials, a query or a fragment")
	}
	if timeout <= 0 {
		return nil, errors.New("the judge's timeout must be positive")
	}
	key := strings.TrimSpace(os.Getenv(keyEnv))
	return &Client{
		url:     strings.TrimSuffix(u.String(), "/") + path,
		host:    u.Host,
		timeout: timeout,
		http: &http.Client{
			Transport: transport,
			// A redirect could send the manifest somewhere else.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		key: func() string { return key },
	}, nil
}

// HasKey reports whether an API key was found.
func (c *Client) HasKey() bool { return c.key() != "" }

// URL returns the address requests go to.
func (c *Client) URL() string { return c.url }

// RemoveKey removes the API key from text a server returned.
func (c *Client) RemoveKey(text string) string {
	if !c.HasKey() {
		return text
	}
	return strings.ReplaceAll(text, c.key(), "<redacted>")
}

// Post sends request as JSON and decodes the answer into response. It returns
// judge.ErrTooLarge or a *judge.Error.
func (c *Client) Post(ctx context.Context, request, response any) error {
	body, err := json.Marshal(request)
	if err != nil {
		return &judge.Error{Reason: judge.ReasonInternal, Message: "the request couldn't be encoded"}
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	httpRequest, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(body))
	if err != nil {
		return &judge.Error{Reason: judge.ReasonInternal, Message: "the request couldn't be created"}
	}
	httpRequest.Header.Set("Content-Type", "application/json")
	if c.HasKey() {
		httpRequest.Header.Set("Authorization", "Bearer "+c.key())
	}
	httpResponse, err := c.http.Do(httpRequest)
	if err != nil {
		return c.transportError(err)
	}
	defer func() { _ = httpResponse.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(httpResponse.Body, maxResponse+1))
	if err != nil {
		return c.transportError(err)
	}
	if httpResponse.StatusCode != http.StatusOK {
		return c.statusError(httpResponse.StatusCode, data)
	}
	if len(data) > maxResponse {
		return Invalid("the answer is too long")
	}
	if json.Unmarshal(data, response) != nil {
		return Invalid("the answer isn't the expected JSON")
	}
	return nil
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

func (c *Client) statusError(status int, body []byte) error {
	if status == http.StatusRequestEntityTooLarge {
		return judge.ErrTooLarge
	}
	if status == http.StatusBadRequest {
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
	var reply struct {
		Error struct {
			Code any `json:"code"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &reply) == nil {
		if code, ok := reply.Error.Code.(string); ok && errorCode.MatchString(code) {
			message = c.RemoveKey(message + " and code " + code)
		}
	}
	reason := judge.ReasonRejected
	if status == http.StatusTooManyRequests || status == http.StatusRequestTimeout || status >= 500 {
		reason = judge.ReasonUnavailable
	}
	return &judge.Error{Reason: reason, Message: message}
}
