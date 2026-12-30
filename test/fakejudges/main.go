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

// Command fakejudges answers like Jev and like an OpenAI-compatible LLM, for the
// installation test in CI. A manifest violates every rule if it contains "violating", the
// classifier is wrong about one that contains "looks-bad", and the LLM refuses to review
// one that contains "unreviewable". It isn't in cmd/, so it can't get into the image: the
// Dockerfile builds only ./cmd, and .dockerignore leaves out this folder.
package main

import (
	"encoding/json"
	"log"
	"net/http"
	"strings"
	"time"
)

const (
	explanation = "The fake judge found the word it looks for."
	refused     = "unreviewable"
)

func main() {
	server := &http.Server{Addr: ":8080", Handler: handler(), ReadHeaderTimeout: 5 * time.Second}
	log.Fatal(server.ListenAndServe())
}

type object = map[string]any

func handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /systemone", func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			State     string         `json:"state"`
			Questions map[string]any `json:"questions"`
		}
		if !read(w, r, &request) {
			return
		}
		score := 0.95
		for _, word := range []string{"violating", "looks-bad", refused} {
			if inManifest(request.State, word) {
				score = 0.05
			}
		}
		answers := object{}
		for id := range request.Questions {
			answers[id] = object{"type": "noul", "noul": score}
		}
		write(w, object{"answers": answers, "usage": object{"input_tokens": len(request.State) / 4}})
	})
	mux.HandleFunc("POST /chat/completions", func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
			ResponseFormat struct {
				JSONSchema struct {
					Schema struct {
						Properties struct {
							Reviews struct {
								Items struct {
									Properties struct {
										Rule struct {
											Enum []string `json:"enum"`
										} `json:"rule"`
									} `json:"properties"`
								} `json:"items"`
							} `json:"reviews"`
						} `json:"properties"`
					} `json:"schema"`
				} `json:"json_schema"`
			} `json:"response_format"`
		}
		if !read(w, r, &request) {
			return
		}
		verdict := "not_violated"
		for _, message := range request.Messages {
			if message.Role != "user" {
				continue
			}
			if inManifest(message.Content, refused) {
				write(w, object{"choices": []object{{
					"finish_reason": "stop", "message": object{"refusal": "The fake judge refuses."},
				}}})
				return
			}
			if inManifest(message.Content, "violating") {
				verdict = "violated"
			}
		}
		reviews := []object{}
		for _, id := range request.ResponseFormat.JSONSchema.Schema.Properties.Reviews.Items.Properties.Rule.Enum {
			reviews = append(reviews, object{"rule": id, "explanation": explanation, "verdict": verdict})
		}
		content, _ := json.Marshal(object{"reviews": reviews}) // only strings
		write(w, object{"choices": []object{{
			"finish_reason": "stop", "message": object{"content": string(content)},
		}}, "usage": object{"prompt_tokens": 1000, "completion_tokens": 100}})
	})
	return mux
}

// inManifest ignores the rules: only the lines of a manifest are quoted.
func inManifest(prompt, word string) bool {
	for line := range strings.Lines(prompt) {
		if strings.HasPrefix(line, "> ") && strings.Contains(line, word) {
			return true
		}
	}
	return false
}

func read(w http.ResponseWriter, r *http.Request, into any) bool {
	err := json.NewDecoder(r.Body).Decode(into)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
	}
	return err == nil
}

func write(w http.ResponseWriter, answer object) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(answer); err != nil {
		log.Print(err)
	}
}
