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

package redact

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"sigs.k8s.io/yaml"
)

// Assembled so that secret scanners don't take them for real credentials.
var (
	fakeAWSKeyID  = "AKIA" + "ABCDEFGHIJKLMNOP"
	fakeAWSSecret = "abcdefghij/ABCDEFGHIJ" + "+0123456789klmnopqr"
	fakeJWT       = "eyJhbGciOiJub25lIn0" + ".eyJzdWIiOiJ0ZXN0In0" + ".c2lnbmF0dXJl"
	fakeKey       = "-----BEGIN RSA " + "PRIVATE KEY-----\nMIIfake\nfakefake\n-----END RSA " + "PRIVATE KEY-----"
	fakeKeyBase64 = "LS0tLS1CRUdJTiBSU0EgUFJJVkFURSBLRVktLS0t" + "LQpNSUlmYWtl"
)

func parse(t *testing.T, text string) map[string]any {
	t.Helper()
	var obj map[string]any
	if err := yaml.Unmarshal([]byte(text), &obj); err != nil {
		t.Fatalf("%v in\n%s", err, text)
	}
	return obj
}

func TestManifest(t *testing.T) {
	tests := map[string]struct{ in, want string }{
		"field names": {
			`{password: hunter2, adminPassword: x1, api_key: x2, "secret-key": x3, sessionToken: x4, clientSecret: x5, DB_PASS: x6, dbpassword2: x7}`,
			`{password: <redacted>, adminPassword: <redacted>, api_key: <redacted>, "secret-key": <redacted>, sessionToken: <redacted>, clientSecret: <redacted>, DB_PASS: <redacted>, dbpassword2: <redacted>}`,
		},
		"numbers": {`{password: 12345, maxTokens: 4096}`, `{password: <redacted>, maxTokens: 4096}`},
		"no value": {
			`{password: "", token: null, manageMasterUserPassword: true}`,
			`{password: "", token: null, manageMasterUserPassword: true}`,
		},
		"references": {
			`{passwordSecretRef: {name: db, key: password}, tokenExpirationSeconds: 60, secretName: tls, passwordFile: /etc/pw, volumes: [{secret: {secretName: tls, items: [{key: a, path: b}], defaultMode: 420}}], imagePullSecrets: [{name: regcred}]}`,
			`{passwordSecretRef: {name: db, key: password}, tokenExpirationSeconds: 60, secretName: tls, passwordFile: /etc/pw, volumes: [{secret: {secretName: tls, items: [{key: a, path: b}], defaultMode: 420}}], imagePullSecrets: [{name: regcred}]}`,
		},
		"objects and lists below a sensitive name": {
			`{password: {value: hunter2}, tokens: [aaaa, bbbb], credentials: {user: admin, custom: x}}`,
			`{password: {value: <redacted>}, tokens: [<redacted>, <redacted>], credentials: {user: admin, custom: <redacted>}}`,
		},
		"environment variables": {
			`{env: [{name: DB_PASSWORD, value: hunter2}, {name: AWS_REGION, value: eu-west-1}, {name: API_TOKEN, valueFrom: {secretKeyRef: {name: s, key: token}}}]}`,
			`{env: [{name: DB_PASSWORD, value: <redacted>}, {name: AWS_REGION, value: eu-west-1}, {name: API_TOKEN, valueFrom: {secretKeyRef: {name: s, key: token}}}]}`,
		},
		"other pairs": {
			`{set: [{key: adminPassword, value: 1234}], params: [{parameterName: master_password, parameterValue: hunter2}]}`,
			`{set: [{key: adminPassword, value: <redacted>}], params: [{parameterName: master_password, parameterValue: <redacted>}]}`,
		},
		"arguments": {
			`{args: [--password, hunter2, --region, us-east-1, --token=abcd, --password, --verbose]}`,
			`{args: [--password, <redacted>, --region, us-east-1, --token=<redacted>, --password, --verbose]}`,
		},
		"assignments in text": {
			`{note: 'region=us-east-1 password=hunter2; token: "abcd", arn:aws:x:us-east-1:1:secret:name'}`,
			`{note: 'region=us-east-1 password=<redacted>; token: "<redacted>", arn:aws:x:us-east-1:1:secret:name'}`,
		},
		"URLs and headers": {
			`{a: "postgres://app:hunter2@db:5432/x", b: "Authorization: Bearer abcdefghijklmnop1234"}`,
			`{a: "postgres://app:<redacted>@db:5432/x", b: "Authorization: Bearer <redacted>"}`,
		},
		"known formats": {
			fmt.Sprintf(`{a: "id %s", b: %q, c: "x %s y", d: %q, e: %q}`, fakeAWSKeyID, fakeAWSSecret, fakeJWT, fakeKey, fakeKeyBase64),
			`{a: "id <redacted>", b: "<redacted>", c: "x <redacted> y", d: "<redacted>", e: "<redacted>"}`,
		},
		"unfinished private key": {
			fmt.Sprintf(`{a: %q}`, "x "+strings.Split(fakeKey, "-----END")[0]), `{a: "x <redacted>"}`,
		},
		"digests and certificates stay": {
			`{sha: da39a3ee5e6b4b0d3255bfef95601890afd80709, caBundle: LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCk1JSUZha2U=}`,
			`{sha: da39a3ee5e6b4b0d3255bfef95601890afd80709, caBundle: LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCk1JSUZha2U=}`,
		},
		"embedded YAML": {
			"values: |\n  # comment\n  region: eu-west-1\n  auth:\n    password: |\n      hunter2\n",
			"values: |-\n  auth:\n    password: <redacted>\n  region: eu-west-1\n",
		},
		"embedded YAML without secrets keeps its text": {
			"values: |\n  # comment\n  region:   eu-west-1\n", "values: |\n  # comment\n  region:   eu-west-1\n",
		},
		"embedded documents": {
			"m: |\n  a: 1\n  ---\n  {apiVersion: v1, kind: Secret, stringData: {x: hunter2}}\n",
			"m: \"a: 1\\n---\\napiVersion: v1\\nkind: Secret\\nstringData:\\n  x: <redacted>\"\n",
		},
		"embedded JSON": {`{a: '{"auth":{"password":"hunter2"}}'}`, `{a: "auth:\n  password: <redacted>"}`},
		"embedded Secret": {
			`{kind: List, apiVersion: v1, items: [{kind: Secret, apiVersion: v1, metadata: {name: s}, data: {a: Yg==, b: {c: d}}, stringData: {e: f}}]}`,
			`{kind: List, apiVersion: v1, items: [{kind: Secret, apiVersion: v1, metadata: {name: s}, data: {a: <redacted>, b: {c: <redacted>}}, stringData: {e: <redacted>}}]}`,
		},
		"last-applied annotation": {
			`{template: {metadata: {annotations: {kubectl.kubernetes.io/last-applied-configuration: x, a: b}}}}`,
			`{template: {metadata: {annotations: {a: b}}}}`,
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			got := parse(t, tt.in)
			Manifest(got, nil, nil)
			if want := parse(t, tt.want); !reflect.DeepEqual(got, want) {
				t.Errorf("got  %v\nwant %v", got, want)
			}
		})
	}
}

func TestSchemaPasswords(t *testing.T) {
	var schema apiextensionsv1.JSONSchemaProps
	if err := yaml.Unmarshal([]byte(`
properties:
  spec:
    properties:
      login: {type: string, format: password}
      region: {type: string}
      users: {type: array, items: {properties: {pin: {type: integer, format: password}}}}
      extra: {additionalProperties: {type: string, format: password}}
`), &schema); err != nil {
		t.Fatal(err)
	}
	got := parse(t, `spec: {login: hunter2, region: us, users: [{pin: 1234, name: x}], extra: {a: b}}`)
	Manifest(got, &schema, nil)
	want := parse(t, `spec: {login: <redacted>, region: us, users: [{pin: <redacted>, name: x}], extra: {a: <redacted>}}`)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestPaths(t *testing.T) {
	const manifest = `
metadata: {annotations: {example.com/note: n, other: o}}
spec: {a: {b: 1, c: 2}, list: [{x: p, y: q}, {x: r}], names: [s, t], any: {k1: {z: u}, k2: {z: v, w: w}}}`
	tests := map[string]string{
		`metadata.annotations["example.com/note"]`: `[metadata annotations example.com/note]`,
		`spec.a`:        `[spec a]`,
		`spec.list.x`:   `[spec list 0 x] [spec list 1 x]`,
		`spec.list.*.x`: `[spec list 0 x] [spec list 1 x]`,
		`spec.names.*`:  `[spec names 0] [spec names 1]`,
		`spec.any.*.z`:  `[spec any k1 z] [spec any k2 z]`,
		`spec.missing`:  ``,
	}
	for path, want := range tests {
		t.Run(path, func(t *testing.T) {
			parsed, err := ParsePath(path)
			if err != nil {
				t.Fatal(err)
			}
			obj := parse(t, manifest)
			Manifest(obj, nil, []Path{parsed})
			if got := strings.Join(markers(obj, nil), " "); got != want {
				t.Errorf("redacted %s, want %s", got, want)
			}
		})
	}
	for _, path := range []string{"", ".", "a.", ".a", "a..b", `a["b`, "a[0]", `a["b"]c`, `a.["b"]`, `a[""]`} {
		if _, err := ParsePath(path); err == nil {
			t.Errorf("ParsePath(%q) succeeded", path)
		}
	}
}

// markers returns the places in v that hold the marker.
func markers(v any, at []string) []string {
	var found []string
	switch v := v.(type) {
	case map[string]any:
		for _, key := range []string{"metadata", "annotations", "example.com/note", "other", "spec", "a", "b", "c", "list",
			"x", "y", "names", "any", "k1", "k2", "z", "w"} {
			if item, ok := v[key]; ok {
				found = append(found, markers(item, append(slices.Clip(at), key))...)
			}
		}
	case []any:
		for i, item := range v {
			found = append(found, markers(item, append(slices.Clip(at), fmt.Sprint(i)))...)
		}
	case string:
		if v == Marker {
			found = append(found, fmt.Sprint(at))
		}
	}
	return found
}

func TestIsSecret(t *testing.T) {
	for manifest, want := range map[string]bool{
		`{apiVersion: v1, kind: Secret}`:                               true,
		`{apiVersion: v1, kind: SecretList}`:                           true,
		`{kind: secret}`:                                               true,
		`{apiVersion: v1, kind: ConfigMap}`:                            false,
		`{apiVersion: secretsmanager.aws.upbound.io/v1, kind: Secret}`: false,
	} {
		if got := IsSecret(parse(t, manifest)); got != want {
			t.Errorf("IsSecret(%s) = %v", manifest, got)
		}
	}
}

func TestScrub(t *testing.T) {
	values := Manifest(parse(t, `{password: hunter2, token: hunter2-long, apiKey: abc, secretKey: 98765}`), nil, nil)
	got := values.Scrub("hunter2-long hunter2 98765 abc password=other " + fakeJWT)
	if want := "<redacted> <redacted> <redacted> abc password=<redacted> <redacted>"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
		if text := fmt.Sprintf(format, values); strings.Contains(text, "hunter2") {
			t.Errorf("%s prints the values: %s", format, text)
		}
	}
}
