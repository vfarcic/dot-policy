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
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	"github.com/vfarcic/dot-policy/internal/judge"
)

// silent is a decision model that is never asked.
type silent struct{}

func (silent) ID() string { return "silent" }

func (silent) Score(context.Context, judge.ScoreRequest) (judge.ScoreResponse, error) {
	panic("a judge was asked")
}

// TestManifestsDiffer: dot-policy judges equal manifests once, so the second one would have no
// calls and count twice. What counts is what the judges would get: the API server adds
// defaults and drops fields such as "hostPID: false", and secrets are redacted.
func TestManifestsDiffer(t *testing.T) {
	env := &envtest.Environment{
		CRDDirectoryPaths:     []string{"../../../research/2026-12-admission/crds", folder + "/crds"},
		ErrorIfCRDPathMissing: true,
	}
	if _, err := env.Start(); err != nil {
		t.Fatalf("starting envtest (run through `make test`): %v", err)
	}
	t.Cleanup(func() {
		if err := env.Stop(); err != nil {
			t.Error(err)
		}
	})
	kubeconfig := filepath.Join(t.TempDir(), "kubeconfig")
	if err := os.WriteFile(kubeconfig, env.KubeConfig, 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := connect(kubeconfig)
	if err != nil {
		t.Fatal(err)
	}
	d := loadAll(t)
	// It also shows whether the API server accepts all of them.
	if err := c.preflight(t.Context(), d, options{out: t.TempDir()}, io.Discard); err != nil {
		t.Fatal(err)
	}
	engine, err := judge.New(judge.Config{DecisionModel: silent{}, WithoutLLM: true})
	if err != nil {
		t.Fatal(err)
	}
	rules := []judge.Rule{{Name: "any", Text: "Any rule."}}
	seen := map[judge.Fingerprint]string{}
	for _, tc := range d.cases {
		object, err := c.resource(tc, tc.object.GetNamespace()).Create(t.Context(), tc.object.DeepCopy(),
			metav1.CreateOptions{DryRun: []string{metav1.DryRunAll}})
		if err != nil {
			t.Fatalf("%s: %v", tc.ID, err)
		}
		dropAllocated(object)
		prepared, err := engine.Prepare(t.Context(), judge.Input{
			Object: object.Object, HasStatusSubresource: true, Rules: rules,
		})
		if err != nil {
			t.Fatalf("%s: %v", tc.ID, err)
		}
		fingerprint, ok := prepared.Fingerprint()
		if !ok {
			t.Fatalf("%s can't be sent to the judges", tc.ID)
		}
		if other, ok := seen[fingerprint]; ok {
			t.Errorf("%s is the same as %s", tc.ID, other)
		}
		seen[fingerprint] = tc.ID
	}
}

// dropAllocated removes what the API server chooses for a Service only after admission. It
// would make equal ones look different.
func dropAllocated(object *unstructured.Unstructured) {
	if object.GetKind() != "Service" {
		return
	}
	for _, field := range []string{"clusterIP", "clusterIPs", "healthCheckNodePort"} {
		unstructured.RemoveNestedField(object.Object, "spec", field)
	}
	ports, _, _ := unstructured.NestedSlice(object.Object, "spec", "ports")
	for _, port := range ports {
		if port, ok := port.(map[string]any); ok {
			delete(port, "nodePort")
		}
	}
	if len(ports) > 0 {
		_ = unstructured.SetNestedSlice(object.Object, ports, "spec", "ports")
	}
}
