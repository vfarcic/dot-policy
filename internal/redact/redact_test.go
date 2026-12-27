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
	"runtime"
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

func redacted(t *testing.T, obj map[string]any, schema *apiextensionsv1.JSONSchemaProps, paths ...Path) Redacted {
	t.Helper()
	r, err := Manifest(t.Context(), obj, schema, paths)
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
			`{a: "postgres://app:<redacted>@db/x", b: "http://h:8080/eu-west-1/a@b", c: "http://h:80/?u=http://u:p/w@x", d: "oci://r:5000/app@sha256:1"}`,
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
		"commented out":   {"# " + strings.ReplaceAll(fakeKey, "\n", "\n# ") + "\n", "# <redacted>\n"},
		"escaped breaks":  {`"` + strings.ReplaceAll(fakeKey, "\n", `\n`) + `\n"`, `"<redacted>\n"`},
		"on one line":     {strings.ReplaceAll(fakeKey, "\n", " "), "<redacted>"},
		"with headers":    {strings.Replace(fakeKey, "\n", pemHeader, 1), "<redacted>" + strings.TrimSuffix(pemHeader, "\n\n") + "\n<redacted>"},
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
			got := redactFormats(tt.in, func(v any) { fmt.Fprintln(&removed, v) })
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
		list[i] = map[string]any{"password": "x"}
	}
	many := map[string]any{strings.Repeat("é", 1000): list}
	got := redacted(t, many, nil).Paths
	if len(got) != maxPaths || len(got[0]) > maxPathBytes+len("…") || !utf8.ValidString(got[0]) {
		t.Errorf("%d paths, the first is %q", len(got), got[0])
	}
}

// TestExpansionIsBounded uses small documents that would become megabytes, by
// repeating a long string or by indentation. It checks the memory allocated, which
// doesn't depend on how fast the machine is.
func TestExpansionIsBounded(t *testing.T) {
	const repeats = 900
	aliases := "a: &a \"" + strings.Repeat("long text ", 1000) + "\"\npassword: hunter2\nb: [" + strings.Repeat("*a, ", repeats) + "]\n"
	deep := strings.Repeat(`{"a": `, 1000) + `{"password": "hunter2"}` + strings.Repeat("}", 1000)
	for name, doc := range map[string]string{
		"aliases":         aliases,
		"many documents":  strings.Repeat("a: &a "+strings.Repeat("x", 500)+"\npassword: hunter2\nb: ["+strings.Repeat("*a, ", 50)+"]\n---\n", 15),
		"nested aliases":  "a: &a [" + strings.Repeat("x, ", 50) + "]\nb: &b [" + strings.Repeat("*a, ", 50) + "]\nc: &c [" + strings.Repeat("*b, ", 50) + "]\npassword: hunter2\nd: [" + strings.Repeat("*c, ", 50) + "]\n",
		"contains itself": "a: &a [*a]\npassword: hunter2\n",
		"deep":            deep,
	} {
		t.Run(name, func(t *testing.T) {
			obj := map[string]any{"data": map[string]any{"doc": doc}}
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			redacted(t, obj, nil)
			runtime.ReadMemStats(&after)
			limit := uint64(100)
			if name == "aliases" {
				limit = 30 // shows that aliases are counted before they are replaced
			}
			if mb := (after.TotalAlloc - before.TotalAlloc) >> 20; mb > limit {
				t.Errorf("allocated %d MiB for %d bytes", mb, len(doc))
			}
			text := fmt.Sprint(obj)
			if strings.Contains(text, "hunter2") {
				t.Error("the text of a document that isn't expanded was not redacted")
			}
			if len(text) > len(doc)+2*expansionBudget {
				t.Errorf("%d bytes became %d", len(doc), len(text))
			}
		})
	}

	// Aliases as people use them still work.
	obj := map[string]any{"doc": "a: &a {password: {x: hunter2}}\nb: *a\n"}
	redacted(t, obj, nil)
	if want := "a:\n  password:\n    x: <redacted>\nb:\n  password:\n    x: <redacted>"; obj["doc"] != want {
		t.Errorf("got %q", obj["doc"])
	}
}

func TestContextStopsRedaction(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := Manifest(ctx, parse(t, `{a: b}`), nil, nil); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v", err)
	}
}

// TestRenderedSize checks the estimate against the YAML it stands for. It must not
// be higher, or it would reject manifests that fit.
func TestRenderedSize(t *testing.T) {
	for _, text := range []string{
		`{a: b, c: {d: [e, {f: g, h: i}], j: 12, k: true, l: null}}`,
		`{a: {b: "x\ny\nz"}, list: [{a: 1}, {b: {c: [d]}}]}`,
		`{a: {b: {c: {d: {e: {f: {g: h}}}}}}}`,
	} {
		obj := parse(t, text)
		out, err := yaml.Marshal(obj)
		if err != nil {
			t.Fatal(err)
		}
		if got := RenderedSize(obj, 1000); got > len(out) || got < len(out)*3/4 {
			t.Errorf("estimated %d, is %d:\n%s", got, len(out), out)
		}
	}
	if got := RenderedSize(map[string]any{"a": strings.Repeat("x", 100), "b": "c"}, 10); got <= 10 {
		t.Errorf("got %d", got)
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
