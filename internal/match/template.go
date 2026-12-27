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
	"maps"
	"slices"
	"strings"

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
// be recognized. The README lists them for users, except for those that only repeat or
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
	"resources",       // from a LimitRange or a resize, as those of the containers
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

// PodFingerprint is the same for two specs of Pods that run the same. It tells whether a
// Pod is what its owner's template describes: a Pod can be changed later, by "kubectl
// debug" for example, and a user can create one that points at an owner that has
// nothing to do with it.
//
// It leaves out only what Kubernetes itself changes in a Pod of this kind of owner.
// Whatever else changes Pods, such as the injection of a sidecar, makes them differ from
// the template.
//
// The name of the Pod is empty for a template.
func PodFingerprint(owner schema.GroupResource, podName string, spec map[string]any) ([sha256.Size]byte, error) {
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
	for _, field := range []string{"containers", "initContainers"} {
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
	data, err := json.Marshal(kept)
	return sha256.Sum256(data), err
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
	data, err := json.Marshal(kept)
	return sha256.Sum256(data), err
}

// comparableContainer leaves out what Kubernetes changes in a container. token is the name
// of the volume that it added for the service account's token.
func comparableContainer(owner schema.GroupResource, container map[string]any, token string, hostNetwork bool) map[string]any {
	kept := map[string]any{}
	for field, value := range container {
		switch field {
		case "resources", "imagePullPolicy": // AlwaysPullImages sets the latter
			continue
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
