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

package v1alpha1_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/discovery"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/yaml"

	"github.com/vfarcic/dot-policy/api/v1alpha1"
)

var (
	k8s  client.Client
	disc discovery.DiscoveryInterface
)

func TestMain(m *testing.M) {
	os.Exit(run(m))
}

// run is separate from TestMain so that the API server is stopped before os.Exit.
func run(m *testing.M) (code int) {
	env := &envtest.Environment{
		CRDDirectoryPaths:     []string{filepath.Join("..", "..", "config", "crd", "bases")},
		ErrorIfCRDPathMissing: true,
	}
	defer func() {
		if err := env.Stop(); err != nil {
			fmt.Fprintln(os.Stderr, "stopping envtest:", err)
			code = 1
		}
	}()
	cfg, err := env.Start()
	if err != nil {
		fmt.Fprintln(os.Stderr, "starting envtest (run through `make test`):", err)
		return 1
	}
	scheme := runtime.NewScheme()
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if k8s, err = client.New(cfg, client.Options{Scheme: scheme}); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if disc, err = discovery.NewDiscoveryClientForConfig(cfg); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return m.Run()
}

// create submits a Rule with the given spec as YAML, so that what a test leaves
// out is really absent from the request.
func create(t *testing.T, spec string) (*unstructured.Unstructured, error) {
	t.Helper()
	obj := &unstructured.Unstructured{}
	manifest := "apiVersion: policy.devopstoolkit.ai/v1alpha1\nkind: Rule\nmetadata: {generateName: test-}\n" + spec
	if err := yaml.Unmarshal([]byte(manifest), &obj.Object); err != nil {
		t.Fatal(err)
	}
	return obj, k8s.Create(t.Context(), obj)
}

func TestDefaults(t *testing.T) {
	obj, err := create(t, `spec: {rule: r, match: {apiGroups: [apps]}}`)
	if err != nil {
		t.Fatal(err)
	}
	var rule v1alpha1.Rule
	if err := k8s.Get(t.Context(), client.ObjectKeyFromObject(obj), &rule); err != nil {
		t.Fatal(err)
	}
	want := v1alpha1.RuleSpec{Rule: "r", Match: v1alpha1.RuleMatch{
		APIGroups: []string{"apps"},
		Resources: []string{"*"},
		Scope:     v1alpha1.AllScopes,
	}, Severity: v1alpha1.SeverityMedium, Mode: v1alpha1.AuditMode}
	if !reflect.DeepEqual(rule.Spec, want) {
		t.Errorf("spec = %+v, want %+v", rule.Spec, want)
	}
}

func TestValidation(t *testing.T) {
	match := func(fields string) string { return "spec: {rule: r, match: {" + fields + "}}" }
	with := func(field string) string { return `spec: {rule: r, match: {apiGroups: ["*"]}, ` + field + "}" }
	tests := map[string]struct {
		spec  string
		valid bool
	}{
		"all fields": {match(`apiGroups: [apps], resources: [deployments], scope: Cluster, namespaces: {exclude: [prod]}`), true},

		"no spec":              {``, false},
		"no rule":              {`spec: {match: {apiGroups: ["*"]}}`, false},
		"empty rule":           {`spec: {rule: "", match: {apiGroups: ["*"]}}`, false},
		"blank rule":           {`spec: {rule: " \n ", match: {apiGroups: ["*"]}}`, false},
		"multi-line rule":      {`spec: {rule: "One.\nTwo.", match: {apiGroups: ["*"]}}`, true},
		"no match":             {`spec: {rule: r}`, false},
		"no apiGroups":         {match(`resources: ["*"]`), false},
		"null apiGroups":       {match(`apiGroups: null`), false},
		"empty apiGroups":      {match(`apiGroups: []`), false},
		"duplicate apiGroups":  {match(`apiGroups: [apps, apps]`), false},
		"group: all":           {match(`apiGroups: ["*"]`), true},
		"group: core":          {match(`apiGroups: [""]`), true},
		"group: dotted":        {match(`apiGroups: [events.k8s.io]`), true},
		"group: wildcard":      {match(`apiGroups: ["*.aws.m.upbound.io"]`), true},
		"group: one bad entry": {match(`apiGroups: [apps, "a b"]`), false},
		"group: blank":         {match(`apiGroups: [" "]`), false},
		"group: uppercase":     {match(`apiGroups: [Apps]`), false},
		"group: with version":  {match(`apiGroups: [apps/v1]`), false},
		"group: partial label": {match(`apiGroups: ["*aws.upbound.io"]`), false},
		"group: inner star":    {match(`apiGroups: ["s3.*.upbound.io"]`), false},
		"group: trailing star": {match(`apiGroups: ["aws.*"]`), false},
		"group: double star":   {match(`apiGroups: ["*.*.upbound.io"]`), false},
		"group: bare star dot": {match(`apiGroups: ["*."]`), false},
		"group: empty label":   {match(`apiGroups: [a..b]`), false},
		"group: leading dot":   {match(`apiGroups: [.upbound.io]`), false},
		"group: newline":       {match(`apiGroups: ["apps\n"]`), false},

		"resources: empty list":  {match(`apiGroups: ["*"], resources: []`), false},
		"resources: empty name":  {match(`apiGroups: ["*"], resources: [""]`), false},
		"resources: kind":        {match(`apiGroups: ["*"], resources: [Deployment]`), false},
		"resources: subresource": {match(`apiGroups: ["*"], resources: [deployments/scale]`), false},

		"scope: Namespaced": {match(`apiGroups: ["*"], scope: Namespaced`), true},
		"scope: unknown":    {match(`apiGroups: ["*"], scope: cluster`), false},
		"scope: empty":      {match(`apiGroups: ["*"], scope: ""`), false},

		"severity: low":     {with(`severity: low`), true},
		"severity: medium":  {with(`severity: medium`), true},
		"severity: high":    {with(`severity: high`), true},
		"severity: unknown": {with(`severity: critical`), false},
		"severity: case":    {with(`severity: High`), false},
		"severity: empty":   {with(`severity: ""`), false},

		"mode: Audit":   {with(`mode: Audit`), true},
		"mode: Enforce": {with(`mode: Enforce`), true},
		"mode: unknown": {with(`mode: Warn`), false},
		"mode: case":    {with(`mode: enforce`), false},
		"mode: empty":   {with(`mode: ""`), false},

		"exclude: wildcard":  {match(`apiGroups: ["*"], namespaces: {exclude: ["sandbox-*", "*-dev"]}`), true},
		"exclude: empty":     {match(`apiGroups: ["*"], namespaces: {exclude: [""]}`), false},
		"exclude: uppercase": {match(`apiGroups: ["*"], namespaces: {exclude: [Prod]}`), false},
		"exclude: regexp":    {match(`apiGroups: ["*"], namespaces: {exclude: ["sandbox-.+"]}`), false},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := create(t, tt.spec)
			if tt.valid && err != nil {
				t.Errorf("rejected: %v", err)
			}
			if !tt.valid && !apierrors.IsInvalid(err) {
				t.Errorf("err = %v, want an Invalid error", err)
			}
		})
	}
}

func TestSampleIsValid(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "config", "samples", "policy_v1alpha1_rule.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var rule v1alpha1.Rule
	if err := yaml.UnmarshalStrict(data, &rule); err != nil {
		t.Fatal(err)
	}
	if err := k8s.Create(t.Context(), &rule); err != nil {
		t.Error(err)
	}
}

// TestPrinterColumns checks what `kubectl get rule` shows: a wrong JSONPath
// yields an empty cell instead of an error.
func TestPrinterColumns(t *testing.T) {
	obj, err := create(t, `spec: {rule: r, match: {apiGroups: [apps]}, severity: high, mode: Enforce}`)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := disc.RESTClient().Get().
		AbsPath("/apis/policy.devopstoolkit.ai/v1alpha1/rules", obj.GetName()).
		SetHeader("Accept", "application/json;as=Table;v=v1;g=meta.k8s.io").
		DoRaw(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var table metav1.Table
	if err := json.Unmarshal(raw, &table); err != nil {
		t.Fatal(err)
	}
	got := map[string]any{}
	for i, column := range table.ColumnDefinitions {
		got[column.Name] = table.Rows[0].Cells[i]
	}
	for column, want := range map[string]any{
		"Mode": "Enforce", "Severity": "high",
		"Rule": "r", "API Groups": `["apps"]`, "Resources": `["*"]`, "Scope": "*",
	} {
		if got[column] != want {
			t.Errorf("column %q = %v, want %v", column, got[column], want)
		}
	}
}
