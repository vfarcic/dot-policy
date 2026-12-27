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
	"testing"
)

func TestPodFingerprint(t *testing.T) {
	fingerprint := func(pod, spec string) [32]byte {
		t.Helper()
		var object map[string]any
		if err := json.Unmarshal([]byte(spec), &object); err != nil {
			t.Fatal(err)
		}
		sum, err := PodFingerprint(pod, object)
		if err != nil {
			t.Fatal(err)
		}
		return sum
	}
	template := fingerprint("", `{"containers": [{"name": "c", "image": "i", "env": [{"name": "A", "value": "1"}]}],
		"volumes": [{"name": "v", "emptyDir": {}}], "securityContext": {}}`)
	const token = `{"name": "kube-api-access-x", "projected": {}}`
	for name, test := range map[string]struct {
		spec string
		same bool
	}{
		"what Kubernetes adds": {`{"nodeName": "n", "serviceAccountName": "default", "tolerations": [{}], "priority": 0, "hostNetwork": false,
			"containers": [{"name": "c", "image": "i", "imagePullPolicy": "Always", "resources": {"limits": {"cpu": "1"}},
				"env": [{"name": "A", "value": "1"}, {"name": "JOB_COMPLETION_INDEX", "valueFrom": {}}],
				"volumeMounts": [{"name": "kube-api-access-x", "mountPath": "/var/run/secrets/kubernetes.io/serviceaccount"}]}],
			"volumes": [{"name": "v", "emptyDir": {}}, ` + token + `, {"name": "data", "persistentVolumeClaim": {"claimName": "data-web-0"}}]}`, true},
		"another image": {`{"containers": [{"name": "c", "image": "j", "env": [{"name": "A", "value": "1"}]}], "volumes": [{"name": "v", "emptyDir": {}}]}`, false},
		"another container": {`{"containers": [{"name": "c", "image": "i", "env": [{"name": "A", "value": "1"}]}, {"name": "d"}],
			"volumes": [{"name": "v", "emptyDir": {}}]}`, false},
		"a debug container": {`{"containers": [{"name": "c", "image": "i", "env": [{"name": "A", "value": "1"}]}],
			"ephemeralContainers": [{"name": "d"}], "volumes": [{"name": "v", "emptyDir": {}}]}`, false},
		"the host's network": {`{"hostNetwork": true, "containers": [{"name": "c", "image": "i", "env": [{"name": "A", "value": "1"}]}],
			"volumes": [{"name": "v", "emptyDir": {}}]}`, false},
		"another service account": {`{"serviceAccountName": "admin", "containers": [{"name": "c", "image": "i", "env": [{"name": "A", "value": "1"}]}],
			"volumes": [{"name": "v", "emptyDir": {}}]}`, false},
		"a volume of the host": {`{"containers": [{"name": "c", "image": "i", "env": [{"name": "A", "value": "1"}]}],
			"volumes": [{"name": "v", "emptyDir": {}}, {"name": "kube-api-access-x", "hostPath": {"path": "/"}}]}`, false},
		"another claim": {`{"containers": [{"name": "c", "image": "i", "env": [{"name": "A", "value": "1"}]}],
			"volumes": [{"name": "v", "emptyDir": {}}, {"name": "data", "persistentVolumeClaim": {"claimName": "other"}}]}`, false},
		"another index": {`{"containers": [{"name": "c", "image": "i", "env": [{"name": "A", "value": "1"}, {"name": "JOB_COMPLETION_INDEX", "value": "x"}]}],
			"volumes": [{"name": "v", "emptyDir": {}}]}`, false},
	} {
		if got := fingerprint("web-0", test.spec) == template; got != test.same {
			t.Errorf("%s: the same as the template: %v", name, got)
		}
	}
	fingerprint("p", `{"containers": [null, 1], "volumes": "x", "initContainers": {}}`) // must not panic
}
