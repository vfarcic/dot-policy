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
	"strings"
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
	rulematch "github.com/vfarcic/dot-policy/internal/match"
	"github.com/vfarcic/dot-policy/internal/rulefile"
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
	offline := obj.DeepCopy()
	offline.SetName("test")
	err := k8s.Create(t.Context(), obj)
	compareOffline(t, offline.Object, obj, err)
	return obj, err
}

// compareOffline checks that rulefile, which validates rules without a cluster,
// agrees with the API server: on validity, on the reason, and on the defaults.
func compareOffline(t *testing.T, offline map[string]any, created *unstructured.Unstructured, createErr error) {
	t.Helper()
	rule, err := rulefile.Validate(t.Context(), offline)
	if (err == nil) != (createErr == nil) {
		t.Errorf("rulefile says %v, the API server %v", err, createErr)
		return
	}
	if err != nil {
		// The API server may add that it skipped some checks.
		if !strings.Contains(createErr.Error(), strings.TrimSuffix(err.Error(), "]")) {
			t.Errorf("rulefile says %v, the API server %v", err, createErr)
		}
		return
	}
	var want v1alpha1.Rule
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(created.Object, &want); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(rule.Spec, want.Spec) {
		t.Errorf("rulefile sets %+v, the API server %+v", rule.Spec, want.Spec)
	}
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
	}, Severity: v1alpha1.SeverityMedium, Mode: v1alpha1.AuditMode, OnJudgeFailure: v1alpha1.AdmitOnJudgeFailure}
	if !reflect.DeepEqual(rule.Spec, want) {
		t.Errorf("spec = %+v, want %+v", rule.Spec, want)
	}
}

func TestValidation(t *testing.T) {
	match := func(fields string) string { return "spec: {rule: r, match: {" + fields + "}}" }
	with := func(field string) string { return `spec: {rule: r, match: {apiGroups: ["*"]}, ` + field + "}" }
	ruleText := func(length int) string {
		return `spec: {rule: "` + strings.Repeat("a", length) + `", match: {apiGroups: ["*"]}}`
	}
	list := func(n int) string {
		items := make([]string, n)
		for i := range items {
			items[i] = fmt.Sprintf("x%d", i)
		}
		return "[" + strings.Join(items, ", ") + "]"
	}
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
		"longest rule":         {ruleText(4000), true},
		"rule too long":        {ruleText(4001), false},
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

		"threshold: lowest":   {with(`thresholdPercent: 1`), true},
		"threshold: highest":  {with(`thresholdPercent: 100`), true},
		"threshold: zero":     {with(`thresholdPercent: 0`), false},
		"threshold: too high": {with(`thresholdPercent: 101`), false},
		"threshold: fraction": {with(`thresholdPercent: 0.7`), false},

		"onJudgeFailure: Admit":   {with(`onJudgeFailure: Admit`), true},
		"onJudgeFailure: Block":   {`spec: {rule: r, match: {apiGroups: [apps, "*.upbound.io"]}, onJudgeFailure: Block}`, true},
		"onJudgeFailure: Block *": {with(`onJudgeFailure: Block`), false},
		"onJudgeFailure: unknown": {with(`onJudgeFailure: Ignore`), false},
		"onJudgeFailure: empty":   {with(`onJudgeFailure: ""`), false},

		"exclude: wildcard":      {match(`apiGroups: ["*"], namespaces: {exclude: ["sandbox-*", "*-dev"]}`), true},
		"exclude: empty":         {match(`apiGroups: ["*"], namespaces: {exclude: [""]}`), false},
		"exclude: uppercase":     {match(`apiGroups: ["*"], namespaces: {exclude: [Prod]}`), false},
		"most items":             {match(`apiGroups: ` + list(100) + `, resources: ` + list(100) + `, namespaces: {exclude: ` + list(100) + `}`), true},
		"too many apiGroups":     {match(`apiGroups: ` + list(101)), false},
		"too many resources":     {match(`apiGroups: ["*"], resources: ` + list(101)), false},
		"too many exclude items": {match(`apiGroups: ["*"], namespaces: {exclude: ` + list(101) + `}`), false},

		"exclude: regexp": {match(`apiGroups: ["*"], namespaces: {exclude: ["sandbox-.+"]}`), false},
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

// TestNeverMatchingRules checks that a Rule is rejected if it names only what
// rulematch.Covers never covers, and accepted if anything it names can be covered.
func TestNeverMatchingRules(t *testing.T) {
	const secrets, events, apps = "secrets", "events", "apps"
	tests := map[string]struct {
		groups, resources []string // nil resources are left out of the request
		valid             bool
	}{
		"Secrets":                      {[]string{""}, []string{secrets}, false},
		"Secrets and core Events":      {[]string{""}, []string{secrets, events}, false},
		"events.k8s.io Events":         {[]string{"events.k8s.io"}, []string{events}, false},
		"Events in both groups":        {[]string{"", "events.k8s.io"}, []string{events}, false},
		"Leases":                       {[]string{"coordination.k8s.io"}, []string{"leases"}, false},
		"authentication":               {[]string{"authentication.k8s.io"}, nil, false},
		"authorization, all":           {[]string{"authorization.k8s.io"}, []string{"*"}, false},
		"own kinds":                    {[]string{"policy.devopstoolkit.ai"}, []string{"rules"}, false},
		"policy reports":               {[]string{"wgpolicyk8s.io", "openreports.io"}, nil, false},
		"Secrets and an ignored group": {[]string{"", "openreports.io"}, []string{secrets}, false},

		"Secrets and ConfigMaps":   {[]string{""}, []string{secrets, "configmaps"}, true},
		"Secrets in every group":   {[]string{"*"}, []string{secrets}, true},
		"secrets of another group": {[]string{"secretsmanager.aws.m.upbound.io"}, []string{secrets}, true},
		"Secrets or another group": {[]string{"", apps}, []string{secrets}, true},
		"core group":               {[]string{""}, nil, true},
		"lease candidates":         {[]string{"coordination.k8s.io"}, []string{"leasecandidates"}, true},
		"ignored and other group":  {[]string{"authentication.k8s.io", apps}, nil, true},
		"wildcard over own group":  {[]string{"*.devopstoolkit.ai"}, nil, true},
		"RBAC":                     {[]string{"rbac.authorization.k8s.io"}, nil, true},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			fields := map[string]any{"apiGroups": tt.groups}
			if tt.resources != nil {
				fields["resources"] = tt.resources
			}
			spec, err := json.Marshal(map[string]any{"rule": "r", "match": fields})
			if err != nil {
				t.Fatal(err)
			}
			_, err = create(t, "spec: "+string(spec))
			if tt.valid && err != nil {
				t.Errorf("rejected: %v", err)
			}
			if !tt.valid && (!apierrors.IsInvalid(err) || !strings.Contains(err.Error(), "would never apply")) {
				t.Errorf("err = %v, want the never-applies validation error", err)
			}

			// The matcher has to agree. "x" stands for anything a wildcard selects.
			covers := false
			for _, group := range tt.groups {
				for _, resource := range append([]string{"x"}, tt.resources...) {
					covers = covers || rulematch.Covers(
						v1alpha1.RuleMatch{APIGroups: tt.groups, Resources: tt.resources},
						rulematch.Resource{Group: strings.Replace(group, "*", "x", 1), Resource: strings.Replace(resource, "*", "x", 1)},
						nil)
				}
			}
			if covers != tt.valid {
				t.Errorf("rulematch.Covers can match = %v, want %v", covers, tt.valid)
			}
		})
	}
}

func TestExemptionValidation(t *testing.T) {
	const resources = `resources: [{apiGroup: apps, resource: deployments, name: x}]`
	resource := func(fields string) string { return `{rules: [r], reason: because, resources: [{` + fields + `}]}` }
	tests := map[string]struct {
		spec  string
		valid bool
	}{
		"all fields": {`{rules: [r, s.t], reason: because, expiresAt: "2027-01-01T00:00:00Z", ` + resources + `}`, true},
		"core group": {resource(`apiGroup: "", resource: pods, name: x`), true},
		"RBAC name":  {resource(`apiGroup: rbac.authorization.k8s.io, resource: roles, name: "a:b"`), true},

		"no rules":            {`{reason: because, ` + resources + `}`, false},
		"empty rules":         {`{rules: [], reason: because, ` + resources + `}`, false},
		"all rules":           {`{rules: ["*"], reason: because, ` + resources + `}`, false},
		"no resources":        {`{rules: [r], reason: because}`, false},
		"empty resources":     {`{rules: [r], reason: because, resources: []}`, false},
		"no reason":           {`{rules: [r], ` + resources + `}`, false},
		"blank reason":        {`{rules: [r], reason: "  ", ` + resources + `}`, false},
		"expiry isn't a time": {`{rules: [r], reason: because, expiresAt: tomorrow, ` + resources + `}`, false},
		"no group":            {resource(`resource: pods, name: x`), false},
		"group wildcard":      {resource(`apiGroup: "*", resource: pods, name: x`), false},
		"group with version":  {resource(`apiGroup: apps/v1, resource: deployments, name: x`), false},
		"kind":                {resource(`apiGroup: apps, resource: Deployment, name: x`), false},
		"resource wildcard":   {resource(`apiGroup: apps, resource: "*", name: x`), false},
		"no name":             {resource(`apiGroup: apps, resource: deployments`), false},
		"name wildcard":       {resource(`apiGroup: apps, resource: deployments, name: "x-*"`), false},
		"other namespace":     {resource(`apiGroup: apps, resource: deployments, name: x, namespace: y`), false},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			obj := &unstructured.Unstructured{}
			manifest := "apiVersion: policy.devopstoolkit.ai/v1alpha1\nkind: Exemption\n" +
				"metadata: {generateName: test-, namespace: default}\nspec: " + tt.spec
			if err := yaml.Unmarshal([]byte(manifest), &obj.Object); err != nil {
				t.Fatal(err)
			}
			err := client.WithFieldValidation(k8s, metav1.FieldValidationStrict).Create(t.Context(), obj)
			if (err == nil) != tt.valid {
				t.Errorf("err = %v, want valid = %v", err, tt.valid)
			}
		})
	}
}

func TestSampleExemptionIsValid(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "config", "samples", "policy_v1alpha1_exemption.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var exemption v1alpha1.Exemption
	if err := yaml.UnmarshalStrict(data, &exemption); err != nil {
		t.Fatal(err)
	}
	exemption.Namespace = "default"
	if err := k8s.Create(t.Context(), &exemption); err != nil {
		t.Error(err)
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
	obj.Object["status"] = map[string]any{
		"violations": int64(3),
		"conditions": []any{map[string]any{
			"type": "Audited", "status": "True", "reason": "Complete", "message": "", "lastTransitionTime": "2026-12-27T00:00:00Z",
		}},
	}
	if err := k8s.Status().Update(t.Context(), obj); err != nil {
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
		"Violations": 3.0, "Audited": "True",
	} {
		if got[column] != want {
			t.Errorf("column %q = %v, want %v", column, got[column], want)
		}
	}
}
