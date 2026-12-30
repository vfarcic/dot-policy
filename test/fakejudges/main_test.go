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

package main

import (
	"errors"
	"net/http/httptest"
	"testing"

	"github.com/vfarcic/dot-policy/internal/judge"
	"github.com/vfarcic/dot-policy/internal/judge/jev"
	"github.com/vfarcic/dot-policy/internal/judge/openai"
)

// TestAnswers asks through the real adapters, so that a change of what they send or
// expect fails here and not only in CI's cluster.
func TestAnswers(t *testing.T) {
	server := httptest.NewServer(handler())
	defer server.Close()
	t.Setenv(jev.KeyEnv, "no-real-key")
	t.Setenv(openai.KeyEnv, "no-real-key")
	decisionModel, err := jev.New(jev.Config{URL: server.URL, AllowHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	llm, err := openai.New(openai.Config{URL: server.URL, AllowHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	rules := []judge.RuleText{{ID: "R1", Text: "Nothing violating."}, {ID: "R2", Text: "Another."}}
	for name, want := range map[string]struct{ passes, violated bool }{
		"fine": {passes: true}, "looks-bad": {}, "violating": {violated: true},
	} {
		manifest := "metadata:\n  name: " + name
		scores, err := decisionModel.Score(t.Context(), judge.ScoreRequest{Rules: rules, Manifest: manifest})
		if err != nil {
			t.Fatal(err)
		}
		if passes := scores.Scores["R2"] > judge.DefaultThreshold; passes != want.passes {
			t.Errorf("%s: scores = %v", name, scores.Scores)
		}
		answer, err := llm.Review(t.Context(), judge.ReviewRequest{Rules: rules, Manifest: manifest})
		if err != nil {
			t.Fatal(err)
		}
		if len(answer.Reviews) != 2 || answer.Reviews[0].Violated != want.violated ||
			answer.Reviews[1].Explanation != explanation {
			t.Errorf("%s: reviews = %+v", name, answer.Reviews)
		}
	}

	manifest := "metadata:\n  name: " + refused
	scores, err := decisionModel.Score(t.Context(), judge.ScoreRequest{Rules: rules, Manifest: manifest})
	if err != nil || scores.Scores["R2"] > judge.DefaultThreshold {
		t.Errorf("%s: scores = %v, %v", refused, scores.Scores, err)
	}
	_, err = llm.Review(t.Context(), judge.ReviewRequest{Rules: rules, Manifest: manifest})
	if failure, ok := errors.AsType[*judge.Error](err); !ok || failure.Reason != judge.ReasonRefused {
		t.Errorf("%s: %v", refused, err)
	}
}
