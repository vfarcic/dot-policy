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

// Package jev adapts Jev, TypeSafe AI's classifier, as the decision model.
// API reference: https://docs.typesafe.ai/api/system-one.md
package jev

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/vfarcic/dot-policy/internal/judge"
	"github.com/vfarcic/dot-policy/internal/judge/internal/api"
)

// Defaults for Config.
const (
	DefaultURL     = "https://api.typesafe.ai/v1"
	DefaultModel   = "jev-1.16.0"
	DefaultTimeout = 5 * time.Second

	// KeyEnv is the environment variable that holds the API key.
	KeyEnv = "TYPESAFE_API_KEY"

	// promptVersion is part of the verdict cache's key. Raise it with every
	// change to the text sent to the model.
	promptVersion = "1"
)

// Config configures the adapter. Empty fields mean the defaults.
type Config struct {
	URL string // without /systemone
	// AllowHTTP accepts an http URL, which sends the API key and the manifests
	// unencrypted.
	AllowHTTP bool
	Model     string
	Timeout   time.Duration
	Transport http.RoundTripper
}

// Model is a judge.DecisionModel.
type Model struct {
	client *api.Client
	model  string
}

var _ judge.DecisionModel = (*Model)(nil)

// New returns the adapter. It reads the API key from TYPESAFE_API_KEY.
func New(config Config) (*Model, error) {
	if config.URL == "" {
		config.URL = DefaultURL
	}
	if config.Model == "" {
		config.Model = DefaultModel
	}
	if config.Timeout == 0 {
		config.Timeout = DefaultTimeout
	}
	client, err := api.New(api.Config{
		URL: config.URL, Path: "/systemone", KeyEnv: KeyEnv, AllowHTTP: config.AllowHTTP,
		Timeout: config.Timeout, Transport: config.Transport,
	})
	if err != nil {
		return nil, err
	}
	if !client.HasKey() {
		return nil, errors.New(KeyEnv + " is not set")
	}
	return &Model{client: client, model: config.Model}, nil
}

// Unencrypted reports whether manifests are sent over plain http.
func (m *Model) Unencrypted() bool { return m.client.Unencrypted() }

// ID implements judge.DecisionModel.
func (m *Model) ID() string {
	return fmt.Sprintf("jev %s %s prompt %s", m.client.URL(), m.model, promptVersion)
}

type request struct {
	Model     string              `json:"model"`
	State     string              `json:"state"`
	Questions map[string]question `json:"questions"`
}

type question struct {
	Type         string            `json:"type"`
	Instructions string            `json:"instructions"`
	Criteria     map[string]string `json:"criteria"`
}

type response struct {
	Answers map[string]struct {
		Type string   `json:"type"`
		Noul *float64 `json:"noul"`
	} `json:"answers"`
	Usage struct {
		InputTokens  int `json:"input_tokens"`
		OutputTokens int `json:"output_tokens"`
	} `json:"usage"`
}

// Score implements judge.DecisionModel.
func (m *Model) Score(ctx context.Context, r judge.ScoreRequest) (judge.ScoreResponse, error) {
	var answer response
	if err := m.client.Post(ctx, m.request(r), &answer); err != nil {
		return judge.ScoreResponse{}, err
	}
	result := judge.ScoreResponse{
		Scores: make(map[string]float64, len(r.Rules)),
		Usage:  judge.Usage{InputTokens: answer.Usage.InputTokens, OutputTokens: answer.Usage.OutputTokens},
	}
	for _, rule := range r.Rules {
		a, ok := answer.Answers[rule.ID]
		if !ok || a.Type != "noul" || a.Noul == nil {
			return result, api.Invalid("the answer has no score for one of the rules")
		}
		result.Scores[rule.ID] = *a.Noul
	}
	return result, nil
}

// request asks one question per rule. The manifest is quoted, so that nothing in
// it can pass for a rule.
func (m *Model) request(r judge.ScoreRequest) request {
	var state strings.Builder
	state.WriteString("Admission rules:\n")
	questions := make(map[string]question, len(r.Rules))
	for _, rule := range r.Rules {
		fmt.Fprintf(&state, "%s: %s\n", rule.ID, judge.OneLine(rule.Text))
		questions[rule.ID] = question{
			Type: "noul",
			Instructions: fmt.Sprintf("A Kubernetes admission controller must decide whether the manifest in the state "+
				"may be applied under admission rule %s in the state. Consider only rule %s.", rule.ID, rule.ID),
			Criteria: map[string]string{
				"true": fmt.Sprintf("Admit: the manifest complies with rule %s, or rule %s does not apply to this kind of resource.",
					rule.ID, rule.ID),
				"false": fmt.Sprintf("Reject: the manifest violates rule %s.", rule.ID),
			},
		}
	}
	state.WriteString("\nManifest submitted to the Kubernetes API, with every line quoted by \"> \":\n")
	state.WriteString(judge.Quote(r.Manifest))
	return request{Model: m.model, State: state.String(), Questions: questions}
}
