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
	"crypto/sha256"
	"encoding/json"
	"hash/maphash"
	"maps"
	"math"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/api/resource"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// What Kubernetes adds to a Pod, as JSON with sorted fields. TestWhatKubernetesAdds in
// internal/audit compares it with a real API server.
const (
	// tokenVolume is the source of the volume with the service account's token.
	tokenVolume = `{"defaultMode":420,"sources":[` +
		`{"serviceAccountToken":{"expirationSeconds":3607,"path":"token"}},` +
		`{"configMap":{"items":[{"key":"ca.crt","path":"ca.crt"}],"name":"kube-root-ca.crt"}},` +
		`{"downwardAPI":{"items":[{"fieldRef":{"apiVersion":"v1","fieldPath":"metadata.namespace"},"path":"namespace"}]}}]}`
	tokenVolumePrefix = "kube-api-access-"
	tokenMountPath    = "/var/run/secrets/kubernetes.io/serviceaccount"

	// The index of a Pod is an annotation too. Kubernetes before 1.28 used that.
	indexVariable          = `{"name":"JOB_COMPLETION_INDEX","valueFrom":{"fieldRef":{"apiVersion":"v1","fieldPath":"metadata.labels['batch.kubernetes.io/job-completion-index']"}}}`
	indexVariableBefore128 = `{"name":"JOB_COMPLETION_INDEX","valueFrom":{"fieldRef":{"apiVersion":"v1","fieldPath":"metadata.annotations['batch.kubernetes.io/job-completion-index']"}}}`
)

// setByKubernetes are fields of a Pod that Kubernetes sets or changes in ways that can't
// be recognized. docs/audit.md lists them for users, except for those that only repeat or
// follow from others. Every other field is compared, also those that a new version of
// Kubernetes adds.
var setByKubernetes = []string{
	"nodeName",
	"priority", "priorityClassName", "preemptionPolicy", // from the default PriorityClass
	"imagePullSecrets",      // from the service account
	"serviceAccount",        // repeats serviceAccountName
	"hostname", "subdomain", // of StatefulSets and Jobs
	"overhead",        // from the RuntimeClass
	"schedulingGates", // removed one after the other
}

// defaults are what a Pod gets for fields that its template may not have.
var defaults = map[string]any{"serviceAccountName": "default", "enableServiceLinks": true}

// ignoredTolerations are for taints that Kubernetes itself sets on nodes. It adds them to
// Pods, which ones depends on its configuration.
var ignoredTolerations = []string{
	"node.kubernetes.io/not-ready", "node.kubernetes.io/unreachable", "node.kubernetes.io/disk-pressure",
	"node.kubernetes.io/memory-pressure", "node.kubernetes.io/pid-pressure", "node.kubernetes.io/unschedulable",
	"node.kubernetes.io/network-unavailable",
}

// PodTemplate is what the Pods of an owner look like. The zero value describes none.
type PodTemplate struct {
	fingerprint [sha256.Size]byte
	// settings are those that every Pod must have too, see settingsOf.
	settings []uint64
}

// IsZero reports whether the template describes no Pods.
func (t PodTemplate) IsZero() bool { return t.fingerprint == [sha256.Size]byte{} }

// Settings returns how many settings the template keeps in memory.
func (t PodTemplate) Settings() int { return len(t.settings) }

// maxSettings keeps templates from filling the memory, because audit remembers all of
// them. It is enough for about 40 containers. A template with more describes no Pods, so
// they are judged one by one.
const maxSettings = 200

// NewPodTemplate reads the spec of the Pods in an owner's template.
func NewPodTemplate(owner schema.GroupResource, spec map[string]any) (PodTemplate, error) {
	fingerprint, err := podFingerprint(owner, "", spec)
	if err != nil {
		return PodTemplate{}, err
	}
	settings := settingsOf(spec, false)
	if len(settings) > maxSettings {
		return PodTemplate{}, nil
	}
	return PodTemplate{fingerprint, slices.AppendSeq(make([]uint64, 0, len(settings)), maps.Keys(settings))}, nil
}

// Describes reports whether a Pod is what the template says: a Pod can be changed later,
// by "kubectl debug" for example, and a user can create one that points at an owner that
// has nothing to do with it.
//
// It ignores only what Kubernetes itself changes in a Pod of this kind of owner.
// Whatever else changes Pods, such as the injection of a sidecar, makes them differ from
// the template.
func (t PodTemplate) Describes(owner schema.GroupResource, podName string, spec map[string]any) bool {
	fingerprint, err := podFingerprint(owner, podName, spec)
	if err != nil || fingerprint != t.fingerprint {
		return false
	}
	settings := settingsOf(spec, true)
	return !slices.ContainsFunc(t.settings, func(setting uint64) bool { return !settings[setting] })
}

var settingSeed = maphash.MakeSeed()

const alwaysPull = "Always"

// settingsOf returns the requests, limits and pull policies of a template or a Pod, by
// hash. Kubernetes changes them in Pods, but only in one direction: a LimitRange adds
// requests and limits, a resize changes their values, and AlwaysPullImages sets the
// policy to Always. A Pod therefore has all settings of its template, and one that always
// pulls has every policy.
func settingsOf(spec map[string]any, pod bool) map[uint64]bool {
	settings := map[uint64]bool{}
	add := func(setting ...string) {
		var key [5]string
		copy(key[:], setting)
		settings[maphash.Comparable(settingSeed, key)] = true
	}
	addAmounts := func(field, container string, value any) {
		resources, _ := value.(map[string]any)
		for _, kind := range amounts {
			list, _ := resources[kind].(map[string]any)
			for name, amount := range list {
				text, _ := amount.(string)
				if quantity, err := resource.ParseQuantity(text); err == nil && quantity.IsZero() {
					continue // the same as none
				}
				add("resources", field, container, kind, name)
			}
		}
	}
	addAmounts("", "", spec["resources"])
	for _, field := range containerFields {
		list, _ := spec[field].([]any)
		for _, item := range list {
			container, _ := item.(map[string]any)
			name, _ := container["name"].(string)
			addAmounts(field, name, container["resources"])
			policy, _ := container["imagePullPolicy"].(string)
			policies := []string{policy}
			if pod && policy == alwaysPull {
				policies = []string{alwaysPull, "IfNotPresent", "Never", ""}
			}
			for _, policy := range policies {
				add("imagePullPolicy", field, name, policy)
			}
		}
	}
	return settings
}

var (
	containerFields = []string{"containers", "initContainers"}
	// amounts are the fields of resources that Kubernetes changes.
	amounts = []string{"requests", "limits"}
)

func withoutAmounts(value any) map[string]any {
	resources, _ := value.(map[string]any)
	kept := maps.Clone(resources)
	for _, field := range amounts {
		delete(kept, field)
	}
	return kept
}

// ReplicaSetFingerprint is the same for the spec of a Deployment and those of its current
// ReplicaSet. Nothing changes a template on its way from one to the other, so everything
// in it counts, unlike in Pods.
func ReplicaSetFingerprint(spec map[string]any) ([sha256.Size]byte, error) {
	return fingerprintOf(exactTemplate(spec["template"], "pod-template-hash"))
}

// JobFingerprint is the same for the spec of a Job and that in the template of its
// CronJob. Everything counts, except for what the API server adds.
func JobFingerprint(spec map[string]any) ([sha256.Size]byte, error) {
	kept := maps.Clone(spec)
	if kept == nil {
		kept = map[string]any{}
	}
	delete(kept, "selector") // generated, or else manualSelector is set
	setDefault := func(field string, value any) {
		if _, ok := kept[field]; !ok {
			kept[field] = value
		}
	}
	// As SetDefaults_Job in Kubernetes, which it doesn't apply to templates.
	if _, ok := kept["parallelism"]; !ok {
		setDefault("completions", 1)
	}
	setDefault("parallelism", 1)
	setDefault("completionMode", "NonIndexed")
	setDefault("suspend", false)
	setDefault("manualSelector", false)
	backoffLimit, replacement := 6, "TerminatingOrFailed"
	if _, ok := kept["backoffLimitPerIndex"]; ok {
		backoffLimit = math.MaxInt32
	}
	if _, ok := kept["podFailurePolicy"]; ok {
		replacement = "Failed"
	}
	setDefault("backoffLimit", backoffLimit)
	setDefault("podReplacementPolicy", replacement)
	kept["template"] = exactTemplate(kept["template"],
		"controller-uid", "job-name", "batch.kubernetes.io/controller-uid", "batch.kubernetes.io/job-name")
	return fingerprintOf(kept)
}

// exactTemplate returns the template of Pods without the labels that Kubernetes adds.
func exactTemplate(value any, added ...string) map[string]any {
	template, _ := value.(map[string]any)
	metadata, _ := template["metadata"].(map[string]any)
	labels, _ := metadata["labels"].(map[string]any)
	kept := map[string]any{}
	for name, value := range labels {
		if !slices.Contains(added, name) {
			kept[name] = value
		}
	}
	metadata = maps.Clone(metadata)
	if metadata == nil {
		metadata = map[string]any{}
	}
	metadata["labels"] = kept
	delete(metadata, "creationTimestamp") // null in some versions
	return map[string]any{"metadata": metadata, "spec": template["spec"]}
}

func fingerprintOf(value map[string]any) ([sha256.Size]byte, error) {
	data, err := json.Marshal(value)
	return sha256.Sum256(data), err
}

// podFingerprint is the same for a Pod and the template it was created from, apart from
// the settings. The name of the Pod is empty for a template.
func podFingerprint(owner schema.GroupResource, podName string, spec map[string]any) ([sha256.Size]byte, error) {
	kept := map[string]any{}
	for field, value := range spec {
		if !slices.Contains(setByKubernetes, field) && !isUnset(value) {
			kept[field] = value
		}
	}
	for field, value := range defaults {
		if _, ok := kept[field]; !ok {
			kept[field] = value
		}
	}
	replace := func(field string, value any) {
		if kept[field] = value; isUnset(value) {
			delete(kept, field)
		}
	}

	token := "" // the name of the volume
	replace("volumes", without(spec["volumes"], func(volume map[string]any) bool {
		name, _ := volume["name"].(string)
		// Kubernetes adds none if the Pod says so.
		if spec["automountServiceAccountToken"] != false && token == "" && strings.HasPrefix(name, tokenVolumePrefix) &&
			len(volume) == 2 && isJSON(volume["projected"], tokenVolume) {
			token = name
			return true
		}
		claim, _ := volume["persistentVolumeClaim"].(map[string]any)
		return podName != "" && owner == statefulSetOwner.groupResource() && claim != nil && claim["claimName"] == name+"-"+podName
	}))
	replace("resources", withoutAmounts(spec["resources"]))
	for _, field := range containerFields {
		list, _ := spec[field].([]any)
		containers := make([]any, 0, len(list))
		for _, item := range list {
			container, _ := item.(map[string]any)
			containers = append(containers, comparableContainer(owner, container, token, spec["hostNetwork"] == true))
		}
		replace(field, containers)
	}
	replace("tolerations", without(spec["tolerations"], func(toleration map[string]any) bool {
		key, _ := toleration["key"].(string)
		return toleration["operator"] == "Exists" && slices.Contains(ignoredTolerations, key)
	}))
	if owner == daemonSetOwner.groupResource() {
		replace("affinity", withoutNode(spec["affinity"], podName == ""))
	}
	return fingerprintOf(kept)
}

// ClaimFingerprint is the same for the spec of a PersistentVolumeClaim and that of the
// template it was created from, apart from what Kubernetes sets.
func ClaimFingerprint(spec map[string]any) ([sha256.Size]byte, error) {
	kept := map[string]any{}
	for field, value := range spec {
		if field != "volumeName" && (field != "volumeMode" || value != "Filesystem") {
			kept[field] = value
		}
	}
	return fingerprintOf(kept)
}

// comparableContainer leaves out what Kubernetes changes in a container. token is the name
// of the volume that it added for the service account's token.
func comparableContainer(owner schema.GroupResource, container map[string]any, token string, hostNetwork bool) map[string]any {
	kept := map[string]any{}
	for field, value := range container {
		switch field {
		case "imagePullPolicy": // see settingsOf
			continue
		case "resources":
			value = withoutAmounts(value)
		case "volumeMounts":
			value = without(value, func(mount map[string]any) bool {
				return token != "" && len(mount) == 3 && mount["name"] == token && mount["readOnly"] == true && mount["mountPath"] == tokenMountPath
			})
		case "env":
			value = without(value, func(variable map[string]any) bool {
				return owner == jobOwner.groupResource() && (isJSON(variable, indexVariable) || isJSON(variable, indexVariableBefore128))
			})
		case "ports":
			if hostNetwork {
				value = withoutHostPorts(value)
			}
		}
		if !isUnset(value) {
			kept[field] = value
		}
	}
	return kept
}

// withoutHostPorts leaves out the ports of the host that Kubernetes adds with
// hostNetwork: those of the container.
func withoutHostPorts(value any) []any {
	list, _ := value.([]any)
	ports := make([]any, 0, len(list))
	for _, item := range list {
		if port, ok := item.(map[string]any); ok && port["hostPort"] == port["containerPort"] {
			port = maps.Clone(port)
			delete(port, "hostPort")
			item = port
		}
		ports = append(ports, item)
	}
	return ports
}

// withoutNode leaves out the required node affinity, in which the DaemonSet controller
// puts the name of the node, in place of what the template requires. That of a Pod
// stays if it is anything else.
func withoutNode(value any, template bool) any {
	affinity, _ := value.(map[string]any)
	node, _ := affinity["nodeAffinity"].(map[string]any)
	const required = "requiredDuringSchedulingIgnoredDuringExecution"
	if !template && !isOneNode(node[required]) {
		return value
	}
	affinity, node = maps.Clone(affinity), maps.Clone(node)
	delete(node, required)
	delete(affinity, "nodeAffinity")
	if len(node) > 0 {
		affinity["nodeAffinity"] = node
	}
	return affinity
}

func isOneNode(required any) bool {
	selector, _ := required.(map[string]any)
	terms, _ := selector["nodeSelectorTerms"].([]any)
	if len(terms) != 1 {
		return false
	}
	term, _ := terms[0].(map[string]any)
	fields, _ := term["matchFields"].([]any)
	if len(term) != 1 || len(fields) != 1 {
		return false
	}
	field, _ := fields[0].(map[string]any)
	values, _ := field["values"].([]any)
	return field["key"] == "metadata.name" && field["operator"] == "In" && len(values) == 1
}

// isUnset reports whether a value means the same as a missing field.
func isUnset(value any) bool {
	switch v := value.(type) {
	case nil:
		return true
	case bool:
		return false // it can differ from a default
	case []any:
		return len(v) == 0
	case map[string]any:
		return len(v) == 0
	}
	return false
}

func isJSON(value any, want string) bool {
	data, err := json.Marshal(value)
	return err == nil && string(data) == want
}

func without(value any, remove func(map[string]any) bool) []any {
	list, _ := value.([]any)
	return slices.DeleteFunc(slices.Clone(list), func(item any) bool {
		object, ok := item.(map[string]any)
		return ok && remove(object)
	})
}
