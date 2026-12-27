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
	"slices"
	"strings"
)

const serviceAccountMount = "/var/run/secrets/kubernetes.io/serviceaccount"

// PodFingerprint is the same for two specs of Pods that run the same. It tells whether a
// Pod is what its owner's template describes: a Pod can be changed later, by "kubectl
// debug" for example, and a user can create one that points at an owner that has
// nothing to do with it.
//
// It leaves out what Kubernetes itself changes in a Pod: scheduling, the token of the
// service account, claims of StatefulSets, the index of a Job, and resources, which a
// LimitRange or a resize sets. Whatever else changes Pods, such as the injection of a
// sidecar, makes them differ from the template.
//
// The name of the Pod is empty for a template.
func PodFingerprint(podName string, spec map[string]any) ([sha256.Size]byte, error) {
	kept := map[string]any{}
	for _, field := range []string{"containers", "initContainers"} {
		list, _ := spec[field].([]any)
		containers := make([]any, 0, len(list))
		for _, item := range list {
			container, _ := item.(map[string]any)
			containers = append(containers, comparableContainer(container))
		}
		kept[field] = containers
	}
	keep := func(field string, unset any) {
		value, ok := spec[field]
		if list, isList := value.([]any); !ok || isList && len(list) == 0 {
			value = unset
		}
		if object, isObject := value.(map[string]any); isObject && len(object) == 0 {
			value = nil
		}
		kept[field] = value
	}
	keep("ephemeralContainers", nil)
	keep("securityContext", nil)
	keep("hostNetwork", false)
	keep("hostPID", false)
	keep("hostIPC", false)
	keep("hostUsers", nil)
	keep("shareProcessNamespace", false)
	keep("runtimeClassName", nil)
	keep("hostAliases", nil)
	keep("serviceAccountName", "default")

	volumes, _ := spec["volumes"].([]any)
	var others []any
	for _, item := range volumes {
		volume, _ := item.(map[string]any)
		name, _ := volume["name"].(string)
		claim, _ := volume["persistentVolumeClaim"].(map[string]any)
		if _, projected := volume["projected"]; projected && isTokenVolume(name) ||
			podName != "" && claim != nil && claim["claimName"] == name+"-"+podName {
			continue
		}
		others = append(others, item)
	}
	kept["volumes"] = others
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

// isTokenVolume recognizes the volume that the API server adds to every Pod.
func isTokenVolume(name string) bool { return strings.HasPrefix(name, "kube-api-access-") }

func comparableContainer(container map[string]any) map[string]any {
	kept := map[string]any{}
	for field, value := range container {
		switch field {
		case "resources", "imagePullPolicy": // AlwaysPullImages sets the latter
		case "volumeMounts":
			kept[field] = without(value, func(mount map[string]any) bool {
				name, _ := mount["name"].(string)
				return mount["mountPath"] == serviceAccountMount && isTokenVolume(name)
			})
		case "env":
			kept[field] = without(value, func(variable map[string]any) bool {
				_, computed := variable["valueFrom"]
				return variable["name"] == "JOB_COMPLETION_INDEX" && computed
			})
		default:
			kept[field] = value
		}
		if list, ok := kept[field].([]any); ok && len(list) == 0 {
			delete(kept, field)
		}
	}
	return kept
}

func without(value any, remove func(map[string]any) bool) []any {
	list, _ := value.([]any)
	return slices.DeleteFunc(slices.Clone(list), func(item any) bool {
		object, ok := item.(map[string]any)
		return ok && remove(object)
	})
}
