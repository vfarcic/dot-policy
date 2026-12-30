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

package match

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// Parts of the Pods below. The first two are what Kubernetes writes.
const (
	testToken = `{"name": "kube-api-access-x", "projected": {"defaultMode": 420, "sources": [
		{"serviceAccountToken": {"expirationSeconds": 3607, "path": "token"}},
		{"configMap": {"name": "kube-root-ca.crt", "items": [{"key": "ca.crt", "path": "ca.crt"}]}},
		{"downwardAPI": {"items": [{"path": "namespace", "fieldRef": {"apiVersion": "v1", "fieldPath": "metadata.namespace"}}]}}]}}`
	testTokenMount = `{"name": "kube-api-access-x", "readOnly": true, "mountPath": "/var/run/secrets/kubernetes.io/serviceaccount"}`
	testIndex      = `{"name": "JOB_COMPLETION_INDEX", "valueFrom": {"fieldRef": {"apiVersion": "v1",
		"fieldPath": "metadata.labels['batch.kubernetes.io/job-completion-index']"}}}`
	testNode = `{"nodeSelectorTerms": [{"matchFields": [{"key": "metadata.name", "operator": "In", "values": ["n"]}]}]}`
)

// testPod returns the spec of a Pod with additions to its variables, mounts and volumes,
// and with other fields.
func testPod(env, mounts, volumes, fields string) string {
	comma := func(s string) string {
		if s == "" {
			return ""
		}
		return ", " + s
	}
	return `{"containers": [{"name": "c", "image": "i", "env": [{"name": "A", "value": "1"}` + comma(env) + `],
		"volumeMounts": [{"name": "v", "mountPath": "/v"}` + comma(mounts) + `]}],
		"volumes": [{"name": "v", "emptyDir": {}}` + comma(volumes) + `]` + comma(fields) + `}`
}

func TestPodTemplate(t *testing.T) {
	parse := func(spec string) map[string]any {
		t.Helper()
		var object map[string]any
		if err := json.Unmarshal([]byte(spec), &object); err != nil {
			t.Fatal(err, spec)
		}
		return object
	}
	describes := func(o owner, template, pod string) bool {
		t.Helper()
		described, err := NewPodTemplate(o.groupResource(), parse(template))
		if err != nil {
			t.Fatal(err)
		}
		return described.Describes(o.groupResource(), "web-0", parse(pod))
	}
	change := func(text, old, replacement string) string {
		t.Helper()
		changed := strings.Replace(text, old, replacement, 1)
		if changed == text {
			t.Fatalf("%q isn't in %s", old, text)
		}
		return changed
	}
	claim := `{"name": "data", "persistentVolumeClaim": {"claimName": "data-web-0"}}`
	secret := `{"secret": {"name": "s"}}`
	oneNode := `"affinity": {"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": ` + testNode + `}}`

	for name, test := range map[string]struct {
		owner owner
		spec  string
		same  bool
	}{
		"nothing": {replicaSetOwner, testPod("", "", "", ""), true},
		"what Kubernetes sets": {replicaSetOwner, testPod("", testTokenMount, testToken, `"nodeName": "n", "serviceAccountName": "default",
			"serviceAccount": "default", "priority": 0, "priorityClassName": "p", "preemptionPolicy": "Never", "imagePullSecrets": [{"name": "s"}],
			"enableServiceLinks": true, "hostname": "h", "securityContext": {}, "tolerations": [
				{"key": "node.kubernetes.io/not-ready", "operator": "Exists", "effect": "NoExecute", "tolerationSeconds": 300}]`), true},
		"resources": {replicaSetOwner, change(testPod("", "", "", ""), `"image": "i"`,
			`"image": "i", "imagePullPolicy": "Always", "resources": {"limits": {"cpu": "1"}}`), true},
		"a claim":                     {statefulSetOwner, testPod("", "", claim, ""), true},
		"a claim, but no set":         {replicaSetOwner, testPod("", "", claim, ""), false},
		"another claim":               {statefulSetOwner, testPod("", "", change(claim, "data-web-0", "other"), ""), false},
		"an index":                    {jobOwner, testPod(testIndex, "", "", ""), true},
		"an index as an annotation":   {jobOwner, testPod(change(testIndex, "labels", "annotations"), "", "", ""), true},
		"an index, but no Job":        {replicaSetOwner, testPod(testIndex, "", "", ""), false},
		"another index":               {jobOwner, testPod(`{"name": "JOB_COMPLETION_INDEX", "value": "x"}`, "", "", ""), false},
		"an index from a Secret":      {jobOwner, testPod(`{"name": "JOB_COMPLETION_INDEX", "valueFrom": {"secretKeyRef": {"name": "s", "key": "k"}}}`, "", "", ""), false},
		"an index from another place": {jobOwner, testPod(change(testIndex, "metadata.labels['batch.kubernetes.io/job-completion-index']", "spec.serviceAccountName"), "", "", ""), false},
		"a node":                      {daemonSetOwner, testPod("", "", "", oneNode), true},
		"a node, but no DaemonSet":    {replicaSetOwner, testPod("", "", "", oneNode), false},
		"another affinity":            {daemonSetOwner, testPod("", "", "", change(oneNode, "metadata.name", "metadata.uid")), false},
		"a Secret as the token": {replicaSetOwner, testPod("", testTokenMount,
			`{"name": "kube-api-access-x", "projected": {"sources": [`+secret+`]}}`, ""), false},
		"a Secret besides the token":          {replicaSetOwner, testPod("", testTokenMount, change(testToken, `"sources": [`, `"sources": [`+secret+`, `), ""), false},
		"a token for another audience":        {replicaSetOwner, testPod("", testTokenMount, change(testToken, `"path": "token"`, `"path": "token", "audience": "a"`), ""), false},
		"two tokens":                          {replicaSetOwner, testPod("", testTokenMount, testToken+","+change(testToken, "access-x", "access-y"), ""), false},
		"a volume of the host":                {replicaSetOwner, testPod("", "", `{"name": "kube-api-access-x", "hostPath": {"path": "/"}}`, ""), false},
		"the token elsewhere":                 {replicaSetOwner, testPod("", change(testTokenMount, "/var/", "/other/"), testToken, ""), false},
		"another volume as the token":         {replicaSetOwner, testPod("", change(testTokenMount, "kube-api-access-x", "v"), testToken, ""), false},
		"a token although the Pod wants none": {replicaSetOwner, testPod("", testTokenMount, testToken, `"automountServiceAccountToken": false`), false},
		"another image":                       {replicaSetOwner, change(testPod("", "", "", ""), `"image": "i"`, `"image": "j"`), false},
		"another container":                   {replicaSetOwner, change(testPod("", "", "", ""), `"containers": [`, `"containers": [{"name": "d"}, `), false},
		"a debug container":                   {replicaSetOwner, testPod("", "", "", `"ephemeralContainers": [{"name": "d"}]`), false},
		"a port of the host": {replicaSetOwner, change(testPod("", "", "", ""), `"image": "i"`,
			`"image": "i", "ports": [{"containerPort": 80, "hostPort": 80}]`), false},
		"a field that is new in Kubernetes": {replicaSetOwner, testPod("", "", "", `"brandNew": "x"`), false},
		"another toleration":                {replicaSetOwner, testPod("", "", "", `"tolerations": [{"operator": "Exists"}]`), false},
	} {
		if got := describes(test.owner, testPod("", "", "", ""), test.spec); got != test.same {
			t.Errorf("%s: the same as the template: %v", name, got)
		}
	}
	const yes = "true"
	for field, value := range map[string]string{
		"hostNetwork": yes, "hostPID": yes, "hostIPC": yes, "hostUsers": yes, "shareProcessNamespace": yes,
		"securityContext": `{"runAsUser": 0}`, "serviceAccountName": `"admin"`, "automountServiceAccountToken": yes,
		"nodeSelector": `{"a": "b"}`, "affinity": `{"podAffinity": {"a": []}}`, "runtimeClassName": `"r"`, "dnsPolicy": `"None"`,
		"dnsConfig": `{"nameservers": ["1.1.1.1"]}`, "hostAliases": `[{"ip": "1.1.1.1"}]`, "enableServiceLinks": "false",
		"schedulerName": `"s"`, "restartPolicy": `"Never"`, "terminationGracePeriodSeconds": "1", "activeDeadlineSeconds": "1",
		"topologySpreadConstraints": "[{}]", "resourceClaims": `[{"name": "c"}]`, "hostnameOverride": `"h"`,
	} {
		if describes(replicaSetOwner, testPod("", "", "", ""), testPod("", "", "", `"`+field+`": `+value)) {
			t.Errorf("a difference in %s isn't noticed", field)
		}
	}
	for _, o := range []owner{replicaSetOwner, daemonSetOwner, jobOwner, statefulSetOwner} { // must not panic
		nonsense := `{"containers": [null, 1, {"env": 1, "volumeMounts": {}, "ports": [1], "resources": 1, "imagePullPolicy": 1},
			{"resources": {"limits": 1, "requests": {"cpu": {}}}}], "volumes": "x", "initContainers": {}, "resources": [],
			"hostNetwork": true, "tolerations": 1, "affinity": {"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {"nodeSelectorTerms": [1]}}}}`
		describes(o, nonsense, nonsense)
		describes(o, `{"affinity": 1}`, "null")
	}
	if (PodTemplate{}).Describes(replicaSetOwner.groupResource(), "p", parse(testPod("", "", "", ""))) {
		t.Error("the zero value describes a Pod")
	}
}

// TestSettings checks what Kubernetes changes in only one direction.
func TestSettings(t *testing.T) {
	const template = `{"containers": [{"name": "c", "imagePullPolicy": "IfNotPresent", "resources": {
			"limits": {"memory": "1Gi", "cpu": "0"}, "requests": {"cpu": "1"}, "claims": [{"name": "gpu"}]}}],
		"initContainers": [{"name": "i", "imagePullPolicy": "Always"}], "resources": {"limits": {"cpu": "2"}}}`
	parse := func(text string) (spec map[string]any) {
		t.Helper()
		if err := json.Unmarshal([]byte(text), &spec); err != nil {
			t.Fatal(err, text)
		}
		return spec
	}
	const ifNotPresent = `"IfNotPresent"`
	owner := replicaSetOwner.groupResource()
	described, err := NewPodTemplate(owner, parse(template))
	if err != nil {
		t.Fatal(err)
	}
	for name, test := range map[string]struct {
		old, replacement string
		same             bool
	}{
		"nothing":                    {"", "", true},
		"a resize":                   {`"memory": "1Gi"`, `"memory": "2Gi"`, true},
		"a limit from a LimitRange":  {`"limits": {"memory"`, `"limits": {"ephemeral-storage": "1Gi", "memory"`, true},
		"AlwaysPullImages":           {ifNotPresent, `"Always"`, true},
		"no limits":                  {`"limits": {"memory": "1Gi", "cpu": "0"}, `, "", false},
		"no memory limit":            {`"memory": "1Gi", `, "", false},
		"a limit of nothing":         {`"memory": "1Gi"`, `"memory": "0"`, false},
		"no requests":                {`"requests": {"cpu": "1"}, `, "", false},
		"a request that moved":       {`"requests": {"cpu": "1"}`, `"requests": {"memory": "1"}`, false},
		"no limit of the whole Pod":  {`, "resources": {"limits": {"cpu": "2"}}}`, "}", false},
		"no claims":                  {`, "claims": [{"name": "gpu"}]`, "", false},
		"never pulls":                {ifNotPresent, `"Never"`, false},
		"no longer pulls every time": {`"Always"`, ifNotPresent, false},
	} {
		if test.old != "" && !strings.Contains(template, test.old) {
			t.Fatalf("%s: the template has no %s", name, test.old)
		}
		if got := described.Describes(owner, "p", parse(strings.Replace(template, test.old, test.replacement, 1))); got != test.same {
			t.Errorf("%s: described by the template: %v", name, got)
		}
	}

	many := make([]any, 0, maxSettings+1)
	for i := range maxSettings {
		many = append(many, map[string]any{"name": fmt.Sprint(i)})
	}
	for count, want := range map[int]bool{maxSettings: true, maxSettings + 1: false} {
		spec := map[string]any{"containers": append(slices.Clone(many), map[string]any{"name": "last"})[:count]}
		described, err := NewPodTemplate(owner, spec)
		if err != nil {
			t.Fatal(err)
		}
		// Audit counts the settings, not the space that a slice keeps for more.
		if cap(described.settings) != described.Settings() {
			t.Errorf("%d settings take the space of %d", described.Settings(), cap(described.settings))
		}
		if got := described.Describes(owner, "p", spec); got != want {
			t.Errorf("a template with %d settings describes its Pods: %v", count, got)
		}
	}
}
