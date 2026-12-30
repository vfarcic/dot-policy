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
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"sigs.k8s.io/yaml"
)

// Assembled so that secret scanners don't take them for real credentials.
var (
	fakeAWSKeyID  = "AKIA" + "ABCDEFGHIJKLMNOP"
	fakeAWSSecret = "abcdefghij/ABCDEFGHIJ" + "+0123456789klmnopqr"
	fakeJWT       = "eyJhbGciOiJub25lIn0" + ".eyJzdWIiOiJ0ZXN0In0" + ".c2lnbmF0dXJl"
	fakeKey       = keyBegin + "\n" + keyLines + "\n" + keyEnd
	fakeKeyBase64 = base64.StdEncoding.EncodeToString([]byte(fakeKey))
	fakeGitHub    = "gh" + "p_" + strings.Repeat("aB1", 12)

	keyBegin = "-----BEGIN RSA " + "PRIVATE KEY-----"
	keyEnd   = "-----END RSA " + "PRIVATE KEY-----"
	keyLines = strings.Repeat("MIIfake+0", 7) + "A\n" + strings.Repeat("fake/KEY1", 7) + "B\nQ29k0A=="
)

// wrap breaks text into lines of 76 characters, as the base64 command does.
func wrap(text string) string {
	var lines []string
	for line := range slices.Chunk([]byte(text), 76) {
		lines = append(lines, string(line))
	}
	return strings.Join(lines, "\n")
}

// testLimit is the engine's default limit on manifests.
const testLimit = 128 << 10

func redacted(t *testing.T, obj map[string]any, schema *apiextensionsv1.JSONSchemaProps, paths ...Path) Redacted {
	t.Helper()
	r, err := Manifest(t.Context(), obj, schema, paths, testLimit)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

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
		"a key next to nothing that it could be the key of": {
			`{credentials: {key: hunter2}, a: {credentials: {user: u, Key: hunter2}}, token: {name: db, key: password}, secret: {secretName: s, key: k}}`,
			`{credentials: {key: <redacted>}, a: {credentials: {user: u, Key: <redacted>}}, token: {name: db, key: password}, secret: {secretName: s, key: k}}`,
		},
		"selectors": {
			`{matchExpressions: [{key: topology-token, operator: In, values: [eu-west-1]}], tolerations: [{key: token, operator: Equal, value: x}]}`,
			`{matchExpressions: [{key: topology-token, operator: In, values: [eu-west-1]}], tolerations: [{key: token, operator: Equal, value: x}]}`,
		},
		"known formats as keys": {
			fmt.Sprintf(`{%s: a, %s: {password: b}, "<redacted>": c}`, fakeAWSKeyID, fakeGitHub),
			`{<redacted>: c, <redacted>-1: a, <redacted>-2: {password: <redacted>}}`,
		},
		"other pairs": {
			`{set: [{key: adminPassword, value: 1234}], params: [{parameterName: master_password, parameterValue: hunter2}]}`,
			`{set: [{key: adminPassword, value: <redacted>}], params: [{parameterName: master_password, parameterValue: <redacted>}]}`,
		},
		"arguments": {
			`{args: [--password, hunter2, --region, us-east-1, --token=abcd, --password, --verbose]}`,
			`{args: [--password, <redacted>, --region, us-east-1, --token=<redacted>, --password, --verbose]}`,
		},
		"flags in lists that hold no command line": {
			`{verbs: [--token, get], rules: [{apiGroups: [--token, apps], resources: [--password, pods]}], a: '{"verbs": ["--token", "get"], "x": ["--token", "y"]}'}`,
			`{verbs: [--token, get], rules: [{apiGroups: [--token, apps], resources: [--password, pods]}], a: '{"verbs": ["--token", "get"], "x": ["--token", "y"]}'}`,
		},
		"flags in lists of custom resources": {
			`{command: [x, --token, a], extraArgs: [--token, a], container_flags: [--token, a], cliOptions: [[--token, a]], example.com/args: [--token, a], b: '{"kubeletArguments": ["--token", "a"], "entrypoint": [["--token", "a"]]}'}`,
			`{command: [x, --token, <redacted>], extraArgs: [--token, <redacted>], container_flags: [--token, <redacted>], cliOptions: [[--token, <redacted>]], example.com/args: [--token, <redacted>], b: '{"kubeletArguments": ["--token", "<redacted>"], "entrypoint": [["--token", "<redacted>"]]}'}`,
		},
		"lists below a list of arguments": {
			`{args: [{verbs: [--token, get]}], a: '{"args": [{"verbs": ["--token", "get"]}]}'}`,
			`{args: [{verbs: [--token, get]}], a: '{"args": [{"verbs": ["--token", "get"]}]}'}`,
		},
		"flags before punctuation": {
			`{args: [--token, "*", --token, /, --token, "* * *"], a: '{"args": ["--token", "*"]}', b: 'x --token * --password "/*"'}`,
			`{args: [--token, "*", --token, /, --token, "* * *"], a: '{"args": ["--token", "*"]}', b: 'x --token * --password "/*"'}`,
		},
		"commands by other names": {
			`{runcmd: [[curl, --password, a]], bootcmd: [x, --token, a], cmdline: [--token, a], extraargs: [--token, a], entryPoint: [--token, a], entry: [--token, b], point: [--token, b], pointOfEntry: [--token, b]}`,
			`{runcmd: [[curl, --password, <redacted>]], bootcmd: [x, --token, <redacted>], cmdline: [--token, <redacted>], extraargs: [--token, <redacted>], entryPoint: [--token, <redacted>], entry: [--token, b], point: [--token, b], pointOfEntry: [--token, b]}`,
		},
		"arguments as a list in a string": {
			`{args: '["--token","x"]', a: '{"args": "[\"--token\",\"x\"]"}', verbs: '["--token","x"]'}`,
			`{args: '["--token","<redacted>"]', a: '{"args": "[\"--token\",\"<redacted>\"]"}', verbs: '["--token","x"]'}`,
		},
		"passwords of punctuation": {
			`{args: [--password, "!@#$%^&*", --password, "*/*, */*, *", --password, "[]"]}`,
			`{args: [--password, <redacted>, --password, "*/*, */*, *", --password, "[]"]}`,
		},
		"arguments in text": {
			`{a: "run --password hunter2 --region eu-west-1", b: "x -token='a b' --api-key \"c d\" --secret \\\n  hunter2", c: "--password --verbose; my-token eu-west-1; --token-file /x"}`,
			`{a: "run --password <redacted> --region eu-west-1", b: "x -token='<redacted>' --api-key \"<redacted>\" --secret \\\n  <redacted>", c: "--password --verbose; my-token eu-west-1; --token-file /x"}`,
		},
		"assignments in text": {
			`{note: 'region=us-east-1 password=hunter2; token: "abcd", arn:aws:x:us-east-1:1:secret:name'}`,
			`{note: 'region=us-east-1 password=<redacted>; token: "<redacted>", arn:aws:x:us-east-1:1:secret:name'}`,
		},
		"URLs and headers": {
			`{a: "postgres://app:hunter2@db:5432/x", b: "Authorization: Bearer abcdefghijklmnop1234"}`,
			`{a: "postgres://app:<redacted>@db:5432/x", b: "Authorization: Bearer <redacted>"}`,
		},
		"slashes in URLs": {
			`{a: "postgres://app:hun/ter2@db/x", b: "http://h:8080/eu-west-1/a@b", c: "http://h:80/?u=http://u:p/w@x", d: "oci://r:5000/app@sha256:1"}`,
			`{a: "postgres://app:<redacted>@db/x", b: "http://h:8080/eu-west-1/a@b", c: "http://h:80/?u=http://u:<redacted>@x", d: "oci://r:5000/app@sha256:1"}`,
		},
		"at signs in URLs": {
			`{a: "redis://u:p@ss@host", b: "redis://u:p@s@s/w@ rd@host:6379/0", c: "https://u:p/w@ss@host/a@b", d: "https://u:pw@evil.example.org/a@b", e: "mongodb://u:pw@h1:1,h2@x;https://u:pw@evil.example.org?a@b"}`,
			`{a: "redis://u:<redacted>@host", b: "redis://u:<redacted>@s/w@ rd@host:6379/0", c: "https://u:<redacted>@host/a@b", d: "https://u:<redacted>@evil.example.org/a@b", e: "mongodb://u:<redacted>@h1:1,h2@x;https://u:<redacted>@evil.example.org?a@b"}`,
		},
		"at signs after a URL": {
			`{a: "curl https://u:pw@evil.example.org;ssh a@b", b: "x=https://u:pw@evil.example.org&y=a@b", c: "(https://u:pw@evil.example.org)a@b", d: '["https://u:pw@evil.example.org","a@b"]'}`,
			`{a: "curl https://u:<redacted>@evil.example.org;ssh a@b", b: "x=https://u:<redacted>@evil.example.org&y=a@b", c: "(https://u:<redacted>@evil.example.org)a@b", d: '["https://u:<redacted>@evil.example.org","a@b"]'}`,
		},
		"hosts in URLs": {
			`{a: "https://a.example.com:443,https://evil.example.org/x@y", b: "http://[::1]:8080/x@y", c: "kafka://a:9092,b:9092/x@y", d: "https://a:80,https://u:p/w@evil.example.org"}`,
			`{a: "https://a.example.com:443,https://evil.example.org/x@y", b: "http://[::1]:8080/x@y", c: "kafka://a:9092,b:9092/x@y", d: "https://a:80,https://u:<redacted>@evil.example.org"}`,
		},
		"flags without a value": {
			`{a: "docker login --password-stdin registry.example.com", b: "psql --no-password db.example.com", args: [--password-stdin, registry.example.com, --no-password, host, --token, x]}`,
			`{a: "docker login --password-stdin registry.example.com", b: "psql --no-password db.example.com", args: [--password-stdin, registry.example.com, --no-password, host, --token, <redacted>]}`,
		},
		"known tokens": {
			fmt.Sprintf(`{a: "x %s y", b: %q, c: %q, d: sk-my-cluster-name-in-eu-west-1}`, fakeGitHub, "glp"+"at-aBcDeFgHiJ0123456789", "sk"+"-proj-aBcDeFgHiJ0123456789"),
			`{a: "x <redacted> y", b: "<redacted>", c: "<redacted>", d: sk-my-cluster-name-in-eu-west-1}`,
		},
		"known formats": {
			fmt.Sprintf(`{a: "id %s", b: %q, c: "x %s y", d: %q, e: %q}`, fakeAWSKeyID, fakeAWSSecret, fakeJWT, fakeKey, fakeKeyBase64),
			`{a: "id <redacted>", b: "<redacted>", c: "x <redacted> y", d: "<redacted>", e: "<redacted>"}`,
		},
		"unfinished private key": {
			fmt.Sprintf(`{a: %q}`, "x "+strings.Split(fakeKey, "-----END")[0]), `{a: "x <redacted>\n"}`,
		},
		"digests and certificates stay": {
			`{sha: da39a3ee5e6b4b0d3255bfef95601890afd80709, caBundle: LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCk1JSUZha2U=}`,
			`{sha: da39a3ee5e6b4b0d3255bfef95601890afd80709, caBundle: LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCk1JSUZha2U=}`,
		},
		"embedded YAML": {
			"values: |\n  # comment\n  region: eu-west-1\n  auth:\n    password: |\n      hunter2\n",
			"values: |\n  # comment\n  region: eu-west-1\n  auth:\n    password: |\n      <redacted>\n",
		},
		"embedded YAML without secrets keeps its text": {
			"values: |\n  # comment\n  region:   eu-west-1\n", "values: |\n  # comment\n  region:   eu-west-1\n",
		},
		"embedded documents": {
			"m: |\n  a: 1\n  ---\n  {apiVersion: v1, kind: Secret, stringData: {x: hunter2}}\n",
			"m: |\n  a: 1\n  ---\n  {apiVersion: v1, kind: Secret, stringData: {x: <redacted>}}\n",
		},
		"documents after an end marker": {
			"m: |\n  a: 1\n  ...\n  {apiVersion: v1, kind: Secret, data: {x: hunter2}}\n  ... # end\n  env: [{name: PASSWORD, value: x}]\n  a: ...\n",
			"m: |\n  a: 1\n  ...\n  {apiVersion: v1, kind: Secret, data: {x: <redacted>}}\n  ... # end\n  env: [{name: PASSWORD, value: <redacted>}]\n  a: ...\n",
		},
		"JSON objects one after another": {
			"m: |\n  {\"a\": 1}\n  {\"apiVersion\": \"v1\", \"kind\": \"Secret\", \"data\": {\"x\": \"hunter2\"}}\n\n  {\"name\": \"PASSWORD\",\n    \"value\": \"x\"} [{\"name\": \"TOKEN\", \"value\": \"x\"}]\n  not JSON\n",
			"m: |\n  {\"a\": 1}\n  {\"apiVersion\": \"v1\", \"kind\": \"Secret\", \"data\": {\"x\": \"<redacted>\"}}\n\n  {\"name\": \"PASSWORD\",\n    \"value\": \"<redacted>\"} [{\"name\": \"TOKEN\", \"value\": \"<redacted>\"}]\n  not JSON\n",
		},
		"JSON objects after a comment or two markers": {
			"m: |\n  # c\n  {\"a\": 1}\n  {\"name\": \"TOKEN\", \"value\": \"x\"}\n  ...\n  ---\n  {\"a\": 1}\n  {\"name\": \"TOKEN\", \"value\": \"x\"}\n",
			"m: |\n  # c\n  {\"a\": 1}\n  {\"name\": \"TOKEN\", \"value\": \"<redacted>\"}\n  ...\n  ---\n  {\"a\": 1}\n  {\"name\": \"TOKEN\", \"value\": \"<redacted>\"}\n",
		},
		"JSON with surrogates": {
			`{a: '{"n": "\ud83d\ude00 eu-west-1", "x\uD83D": 1, "kind": "Secret", "data": {"a": "\ud83d\ude00hunter2", "b": "\\ud83d"}}', b: '{"c": "{\"d\": \"\\ud83d\\ude00\", \"name\": \"TOKEN\", \"value\": \"x\"}"}'}`,
			`{a: '{"n": "\ud83d\ude00 eu-west-1", "x\uD83D": 1, "kind": "Secret", "data": {"a": "<redacted>", "b": "<redacted>"}}', b: '{"c": "{\"d\": \"\\ud83d\\ude00\", \"name\": \"TOKEN\", \"value\": \"<redacted>\"}"}'}`,
		},
		"embedded JSON": {`{a: '{"auth":{"password":"hunter2"}}'}`, `{a: '{"auth":{"password":"<redacted>"}}'}`},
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
			redacted(t, got, nil)
			if want := parse(t, tt.want); !reflect.DeepEqual(got, want) {
				t.Errorf("got  %v\nwant %v", got, want)
			}
		})
	}
}

// TestPrivateKeys checks that a key is hidden in every form, and that a header
// can't hide anything else, with or without an END line.
func TestPrivateKeys(t *testing.T) {
	const terraform = "resource \"aws_db_instance\" \"x\" {\n  publicly_accessible = true\n  region = \"eu-west-1\"\n}\n"
	encoded := wrap(fakeKeyBase64)
	first, _, _ := strings.Cut(encoded, "\n")
	fakeEncoded := base64.StdEncoding.EncodeToString([]byte(keyBegin + "\n" + terraform + terraform))
	pemHeader := "\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,00FF\n\n"
	for name, tt := range map[string]struct{ in, want string }{
		"whole":           {"x " + fakeKey + "\ny", "x <redacted>\ny"},
		"no END":          {keyBegin + "\n" + keyLines + "\n# y", "<redacted>\n# y"},
		"indented":        {"  " + strings.ReplaceAll(fakeKey, "\n", "\n  ") + "\n", "  <redacted>\n"},
		"commented out":   {"# " + strings.ReplaceAll(fakeKey, "\n", "\n# ") + "\n", "# <redacted>\n# <redacted>\n# <redacted>\n# <redacted>\n# <redacted>\n"},
		"escaped breaks":  {`"` + strings.ReplaceAll(fakeKey, "\n", `\n`) + `\n"`, `"<redacted>\n"`},
		"on one line":     {strings.ReplaceAll(fakeKey, "\n", " "), "<redacted>"},
		"with headers":    {strings.Replace(fakeKey, "\n", pemHeader, 1), "<redacted>" + pemHeader + "<redacted>"},
		"two":             {fakeKey + "\n" + fakeKey, "<redacted>\n<redacted>"},
		"base64":          {"k " + fakeKeyBase64 + " y", "k <redacted> y"},
		"wrapped base64":  {encoded + "\nregion: eu-west-1", "<redacted>\nregion: eu-west-1"},
		"cut-off base64":  {first, "<redacted>"},
		"fake header":     {"# " + keyBegin + "\n" + terraform, "# <redacted>\n" + terraform},
		"fake END":        {"# " + keyBegin + "\n" + terraform + "# " + keyEnd, "# <redacted>\n" + terraform + "# " + keyEnd},
		"fake PEM header": {"# " + keyBegin + "\nregion: eu-west-1\n" + keyLines, "# <redacted>\nregion: eu-west-1\n<redacted>"},
		"a word below":    {"geo:\n  # " + keyBegin + "\n  frankfurt\n  # " + keyEnd, "geo:\n  # <redacted>\n  frankfurt\n  # " + keyEnd},
		"a word below a key in a comment": {
			"geo:\n  # " + strings.ReplaceAll(keyBegin+"\n"+keyLines, "\n", " ") + "\n  frankfurt", "geo:\n  # <redacted>\n  frankfurt",
		},
		"fake header in base64": {fakeEncoded, fakeEncoded},
	} {
		t.Run(name, func(t *testing.T) {
			var removed strings.Builder
			f := finder{work: newBudget(t.Context(), 1<<20), found: func(secret string) { fmt.Fprintln(&removed, secret) }}
			got := hide(tt.in, f.formats(tt.in, true))
			if got != tt.want {
				t.Errorf("got\n%s\nwant\n%s", got, tt.want)
			}
			if strings.Contains(removed.String(), "eu-west-1") {
				t.Errorf("removed %s", removed.String())
			}
		})
	}
}

func TestPathsOfRedactedFields(t *testing.T) {
	obj := parse(t, `
metadata: {annotations: {example.com/token: hunter2, `+fakeGitHub+`: a}}
spec:
  containers: [{name: a}, {env: [{name: A_REGION, value: us}, {name: DB_PASSWORD, value: hunter2}], args: [--token, hunter2]}]
  credentials: {a: hunter2, empty: "", hidden: <redacted>, flag: true}
  config: "a: 1\npassword: hunter2\ntoken: hunter2\n"
items: [{apiVersion: v1, kind: Secret, data: {k: hunter2}}, {apiVersion: v1, kind: SecretList, items: [{data: {k: hunter2}}]}]`)
	want := []string{
		`items[0].data.k`, `items[1].items[0].data.k`,
		`metadata.annotations["example.com/token"]`, `metadata.annotations["<redacted>"]`,
		`spec.config`, `spec.containers[1].args[1]`, `spec.containers[1].env[1].value`, `spec.credentials.a`,
	}
	if got := redacted(t, obj, nil).Paths; !slices.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}

	list := make([]any, 200)
	for i := range list {
		list[i] = map[string]any{passwordField: "x"}
	}
	many := map[string]any{strings.Repeat("é", 1000): list}
	got := redacted(t, many, nil).Paths
	if len(got) != maxPaths || len(got[0]) > maxPathBytes+len("…") || !utf8.ValidString(got[0]) {
		t.Errorf("%d paths, the first is %q", len(got), got[0])
	}
}

func TestContextStopsRedaction(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := Manifest(ctx, parse(t, `{a: b}`), nil, nil, testLimit); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v", err)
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
	redacted(t, got, &schema)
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
			redacted(t, obj, nil, parsed)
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

// TestScrubSurrogates checks that a secret is known as what its escapes stand for.
func TestScrubSurrogates(t *testing.T) {
	obj := map[string]any{"a": `{"password": "hunter2-\ud83d\ude00", "b": "{\"token\": \"\\uD83D\\uDE00-hunter3\"}"}`}
	values := redacted(t, obj, nil).Values
	if got, want := values.Scrub("x hunter2-😀 y 😀-hunter3 z"), "x <redacted> y <redacted> z"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestScrub(t *testing.T) {
	values := redacted(t, parse(t, `{password: hunter2, token: hunter2-long, apiKey: abc, secretKey: 98765}`), nil).Values
	got := values.Scrub("hunter2-long hunter2 98765 abc password=other The --password flag is set " + fakeJWT)
	if want := "<redacted> <redacted> <redacted> abc password=<redacted> The --password flag is set <redacted>"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
		if text := fmt.Sprintf(format, values); strings.Contains(text, "hunter2") {
			t.Errorf("%s prints the values: %s", format, text)
		}
	}
}
