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

package main

import (
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"unicode"

	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/vfarcic/dot-policy/internal/crd"
	"github.com/vfarcic/dot-policy/internal/judge"
	"github.com/vfarcic/dot-policy/internal/judge/jev"
	"github.com/vfarcic/dot-policy/internal/judge/openai"
	"github.com/vfarcic/dot-policy/internal/judgeflags"
)

const (
	bundled = "../../examples/databases-stay-internal"

	configMap = "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: cm}\n"
	crdFlag   = "-crds"
	jsonFlag  = "-output=json"
	ruleA     = "a.yaml"
	ruleB     = "b.yaml"
	goodFile  = "examples/admit/good.yaml"
	badFile   = "examples/reject/bad.yaml"
	badForA   = "examples/reject/a/bad.yaml"
	linkFile  = "examples/admit/link.yaml"
	bad       = "data: {note: VIOLATES-A}\n"

	noExamples = "there are no examples in the folder"
	crdFile    = "crds/x.yaml"
	redefines  = "Deployment.apps is built into Kubernetes"
)

func rule(name string) string {
	return "apiVersion: policy.devopstoolkit.ai/v1alpha1\nkind: Rule\nmetadata: {name: " + name + "}\n" +
		"spec: {rule: Text of " + name + "., match: {apiGroups: [\"\", example.com]}}\n"
}

// judges are fake: a manifest with VIOLATES-A violates the rule "Text of a.", and
// so on. The LLM overturns the score of one with OVERTURN.
type judges struct {
	t      *testing.T
	mu     sync.Mutex
	bodies []string
	// flaky makes every second score of a manifest with FLAKY low.
	flaky int
	// down is the path that answers with an error.
	down string
}

func newJudges(t *testing.T) *judges {
	t.Helper()
	for _, variable := range os.Environ() {
		if name, _, _ := strings.Cut(variable, "="); strings.HasPrefix(name, judgeflags.EnvPrefix) {
			t.Setenv(name, "")
		}
	}
	j := &judges{t: t}
	server := httptest.NewServer(j)
	t.Cleanup(server.Close)
	t.Setenv(jev.KeyEnv, "k")
	t.Setenv(openai.KeyEnv, "k")
	t.Setenv("DOT_POLICY_JEV_URL", server.URL)
	t.Setenv("DOT_POLICY_LLM_URL", server.URL)
	t.Setenv("DOT_POLICY_ALLOW_HTTP", "true")
	return j
}

func (j *judges) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	data, err := io.ReadAll(r.Body)
	if err != nil {
		j.t.Error(err)
	}
	body := string(data)
	j.mu.Lock()
	defer j.mu.Unlock()
	j.bodies = append(j.bodies, body)
	if r.URL.Path == j.down {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	violated := func(id string) bool {
		for _, name := range []string{"a", "b"} {
			if strings.Contains(body, id+": Text of "+name+".") {
				return strings.Contains(body, "VIOLATES-"+strings.ToUpper(name))
			}
		}
		return false
	}
	ids := []string{"R1", "R2"}
	if r.URL.Path == "/systemone" {
		flaky := false
		if strings.Contains(body, "FLAKY") {
			j.flaky++
			flaky = j.flaky%2 == 0
		}
		answers := map[string]any{}
		for _, id := range ids {
			score := 0.9
			if violated(id) || flaky || strings.Contains(body, "OVERTURN") {
				score = 0
			}
			answers[id] = map[string]any{"type": "noul", "noul": score}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"answers": answers})
		return
	}
	var reviews []map[string]string
	for _, id := range ids {
		if !strings.Contains(body, id+": Text") {
			continue
		}
		verdict := "not_violated"
		if violated(id) || strings.Contains(body, "FLAKY") {
			verdict = "violated"
		}
		reviews = append(reviews, map[string]string{"rule": id, "explanation": "because of x", "verdict": verdict})
	}
	content, _ := json.Marshal(map[string]any{"reviews": reviews})
	_ = json.NewEncoder(w).Encode(map[string]any{"choices": []map[string]any{
		{"finish_reason": "stop", "message": map[string]string{"content": string(content)}},
	}})
}

type files map[string]string

// with returns the files for a run of rule a that passes, changed by more.
func with(more files) files {
	all := files{ruleA: rule("a"), goodFile: configMap, badFile: configMap + bad}
	maps.Copy(all, more)
	return all
}

func writeFile(t *testing.T, file, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// execute writes the files and runs the command in their folder. Files without
// content are left out.
func execute(t *testing.T, content files, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	dir := t.TempDir()
	for name, text := range content {
		if text == "" {
			continue
		}
		writeFile(t, filepath.Join(dir, name), text)
	}
	t.Chdir(dir)
	var out, errs strings.Builder
	code = run(t.Context(), append([]string{"-examples", "examples"}, args...), &out, &errs)
	return code, out.String(), errs.String()
}

func decode(t *testing.T, stdout string) report {
	t.Helper()
	var r report
	if err := json.Unmarshal([]byte(stdout), &r); err != nil {
		t.Fatalf("%v in %s", err, stdout)
	}
	return r
}

func TestPassed(t *testing.T) {
	newJudges(t)
	code, stdout, stderr := execute(t, with(files{
		// All differ, because identical manifests judged at the same time share a request.
		"examples/admit/deeper/two.yml": configMap + "data: {x: y}\n---\n" +
			configMap + "data: {note: OVERTURN, password: hunter22}\n",
		"examples/README.md":       "ignored",
		"examples/admit/README.md": "ignored",
	}), ruleA)
	if code != exitPassed || stderr != "" {
		t.Fatalf("exit code %d\n%s%s", code, stdout, stderr)
	}
	for _, want := range []string{
		"OK          admit/good.yaml: ConfigMap cm\n  expected: admit\n  actual: admit\n" +
			"    a: Passed (score 0.900, threshold 0.70)\n",
		"OK          admit/deeper/two.yml (document 2): ConfigMap cm\n",
		"a: Overturned (score 0.000, threshold 0.70)\n      LLM: because of x\n  redacted: data.password\n",
		"  expected: reject by a\n  actual: reject by a\n" +
			"    a: Violated (score 0.000, threshold 0.70)\n      LLM: because of x\n",
		"Result: passed. 4 examples: 4 matched, 0 mismatched, 0 unstable, 0 not judged. 6 requests to the judges.\n",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("no %q in\n%s", want, stdout)
		}
	}
	if strings.Contains(stdout, "hunter22") {
		t.Errorf("a secret is in\n%s", stdout)
	}
}

func TestWithoutLLM(t *testing.T) {
	j := newJudges(t)
	t.Setenv(openai.KeyEnv, "")
	j.down = "/chat/completions"
	content := with(files{"examples/admit/two.yaml": configMap + "data: {note: OVERTURN}\n"})
	code, stdout, stderr := execute(t, content, "-without-llm", ruleA)
	if code != exitFailed || len(j.bodies) != 3 {
		t.Errorf("exit code %d, %d requests\n%s", code, len(j.bodies), stderr)
	}
	for _, want := range []string{
		"  expected: reject by a\n  actual: reject by a\n" +
			"    a: Violated (score 0.000, threshold 0.50)\n      " + judge.DecidedAlone + "\n",
		"  expected: admit\n  actual: reject by a\n", // nobody overturns it
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("no %q in\n%s", want, stdout)
		}
	}
	_, stdout, _ = execute(t, content, "-without-llm", jsonFlag, ruleA)
	if strings.Count(stdout, `"byClassifier": true`) != 2 {
		t.Errorf("JSON = %s", stdout)
	}
}

func TestMismatches(t *testing.T) {
	newJudges(t)
	code, stdout, _ := execute(t, files{
		ruleA:            rule("a"),
		goodFile:         configMap + bad,
		badFile:          configMap,
		"examples/other": "ignored, because it isn't a manifest",
	}, jsonFlag, ruleA)
	r := decode(t, stdout)
	if code != exitFailed || r.Result != resultFailed || r.Summary.Mismatched != 2 {
		t.Fatalf("exit code %d\n%s", code, stdout)
	}
	good, wrong := r.Examples[0], r.Examples[1]
	if good.Expected != admit || good.Runs[0].Actual != reject || good.Runs[0].Verdicts[0].Explanation != "because of x" ||
		*good.Runs[0].Verdicts[0].Score != 0 {
		t.Errorf("admit example = %+v", good)
	}
	if wrong.Expected != reject || wrong.Rule != "a" || wrong.Runs[0].Actual != admit {
		t.Errorf("reject example = %+v", wrong)
	}
}

// TestJudgeFailure checks that no failure counts as the expected answer.
func TestJudgeFailure(t *testing.T) {
	for _, path := range []string{"/systemone", "/chat/completions"} {
		t.Run(path, func(t *testing.T) {
			newJudges(t).down = path
			code, stdout, _ := execute(t, with(files{goodFile: configMap + "data: {note: OVERTURN}\n"}), jsonFlag, ruleA)
			r := decode(t, stdout)
			if code != exitIncomplete || r.Result != resultIncomplete || r.Summary.NotJudged != 2 {
				t.Fatalf("exit code %d\n%s", code, stdout)
			}
			run := r.Examples[0].Runs[0]
			if run.Actual != unknown || !strings.Contains(run.Verdicts[0].Explanation, "HTTP status 401") {
				t.Errorf("run = %+v", run)
			}
		})
	}
	t.Run("too big", func(t *testing.T) {
		newJudges(t)
		huge := configMap + bad + "binaryData: {x: " + strings.Repeat("a", 200_000) + "}\n"
		code, stdout, _ := execute(t, with(files{badFile: huge}), ruleA)
		if code != exitIncomplete || !strings.Contains(stdout, "NOT JUDGED  reject/bad.yaml") {
			t.Errorf("exit code %d\n%s", code, stdout)
		}
	})
}

func TestCallLimit(t *testing.T) {
	j := newJudges(t)
	code, stdout, _ := execute(t, with(nil), "-max-calls=2", "-concurrency=1", ruleA)
	if code != exitIncomplete || len(j.bodies) != 2 ||
		!strings.Contains(stdout, "the call limit (-max-calls) is reached") {
		t.Errorf("exit code %d, %d requests\n%s", code, len(j.bodies), stdout)
	}
	code, stdout, _ = execute(t, with(nil), "-max-calls=3", "-repeats=2", ruleA)
	if code != exitIncomplete || len(j.bodies) != 2 || !strings.Contains(stdout, "at least 4 requests") {
		t.Errorf("exit code %d, %d requests\n%s", code, len(j.bodies), stdout)
	}
}

func TestRepeats(t *testing.T) {
	j := newJudges(t)
	flaky := with(files{goodFile: configMap + "data: {note: FLAKY}\n"})
	code, stdout, _ := execute(t, flaky, jsonFlag, "-repeats=4", ruleA)
	r := decode(t, stdout)
	if code != exitFailed || r.Summary.Unstable != 1 || r.Summary.Matched != 1 {
		t.Fatalf("exit code %d\n%s", code, stdout)
	}
	if e := r.Examples[0]; e.Status != statusUnstable || len(e.Runs) != 4 || e.matched() != 2 {
		t.Errorf("example = %+v", e)
	}
	// Nothing comes from a cache: 4 and 2 for the flaky example, 8 for the other.
	if len(j.bodies) != 14 || r.Summary.Requests != 14 {
		t.Errorf("%d requests, reported %d", len(j.bodies), r.Summary.Requests)
	}
	_, stdout, _ = execute(t, flaky, "-repeats=2", ruleA)
	if !strings.Contains(stdout, "UNSTABLE    admit/good.yaml: ConfigMap cm\n  expected: admit\n"+
		"  as expected in 1 of 2 runs\n  run 1: admit\n") {
		t.Errorf("text = %s", stdout)
	}
}

// TestNothingGivesTheAnswerAway checks what reaches the judges.
func TestNothingGivesTheAnswerAway(t *testing.T) {
	j := newJudges(t)
	code, stdout, _ := execute(t, files{
		ruleA:                           "# commentinrule\n" + rule("a"),
		"examples/reject/a/pathto.yaml": "# commentinexample\n" + configMap + bad,
	}, ruleA)
	if code != exitPassed || len(j.bodies) != 2 {
		t.Fatalf("exit code %d, %d requests\n%s", code, len(j.bodies), stdout)
	}
	for _, body := range j.bodies {
		for _, hint := range []string{"comment", "pathto", "examples", "reject/", ruleA} {
			if strings.Contains(body, hint) {
				t.Errorf("%q is in %s", hint, body)
			}
		}
	}
}

func TestSeveralRules(t *testing.T) {
	newJudges(t)
	both := configMap + "data: {note: VIOLATES-A VIOLATES-B}\n"
	code, stdout, _ := execute(t, files{
		ruleA: rule("a") + "---\n" + rule("b"), goodFile: configMap,
		badForA:                        configMap + bad,
		"examples/reject/b/both.yaml":  both,
		"examples/reject/b/wrong.yaml": configMap + bad, // rejected, but not by b
	}, jsonFlag, ruleA)
	r := decode(t, stdout)
	if code != exitFailed || r.Summary.Matched != 3 || r.Summary.Mismatched != 1 {
		t.Fatalf("exit code %d\n%s", code, stdout)
	}
	if e := r.Examples[2]; e.Status != statusMatched || !reflect.DeepEqual(e.Runs[0].RejectedBy, []string{"a", "b"}) {
		t.Errorf("both = %+v", e)
	}
	if e := r.Examples[3]; e.Status != statusMismatched || e.Rule != "b" || e.Runs[0].Actual != reject {
		t.Errorf("wrong = %+v", e)
	}
}

func jsonMap(note string) string {
	return `{"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "x"}, "data": {"note": "` + note + `"}}`
}

func TestWarnings(t *testing.T) {
	const (
		noReject = "has no example in reject, so nothing shows that it rejects anything"
		noAdmit  = "has no example in admit, so nothing shows that it admits anything"
	)
	for name, tt := range map[string]struct {
		files files
		rules []string
		want  []problem
	}{
		"none": {nil, []string{ruleA}, nil},
		"untested rule": {files{badFile: "", badForA: configMap + bad,
			ruleB: strings.ReplaceAll(rule("b"), `"", `, "")}, []string{ruleA, ruleB},
			[]problem{{Rule: "b", Message: "no example tests the rule b"}}},
		"only admit":  {files{badFile: ""}, []string{ruleA}, []problem{{Rule: "a", Message: "the rule a " + noReject}}},
		"only reject": {files{goodFile: ""}, []string{ruleA}, []problem{{Rule: "a", Message: "the rule a " + noAdmit}}},
		// b covers a's example, which doesn't test it.
		"example of another rule": {files{badFile: "", badForA: configMap + bad, ruleB: rule("b")},
			[]string{ruleA, ruleB}, []problem{{Rule: "b", Message: "the rule b " + noReject}}},
		"only reject for another rule": {files{badFile: "", goodFile: "", badForA: configMap + bad, ruleB: rule("b")},
			[]string{ruleA, ruleB}, []problem{{Rule: "a", Message: "the rule a " + noAdmit},
				{Rule: "b", Message: "the rule b " + noAdmit}, {Rule: "b", Message: "the rule b " + noReject}}},
		"other extension": {files{badFile: "", "examples/reject/bad.yaml.txt": configMap + bad}, []string{ruleA}, []problem{
			{File: "reject/bad.yaml.txt", Message: "it looks like a manifest, but it is ignored: " +
				"only .yaml, .yml and .json files are examples"},
			{File: "reject", Message: noExamples},
			{Rule: "a", Message: "the rule a " + noReject}}},
		"by content": {files{"examples/other": configMap}, []string{ruleA}, []problem{
			{File: "other", Message: "it looks like a manifest, but it is ignored: " +
				"only .yaml, .yml and .json files are examples"}}},
		"empty folders": {files{"examples/reject/a/x/README.md": "x", "examples/admit/y/README.md": "x"}, []string{ruleA},
			[]problem{{File: "admit/y", Message: noExamples},
				{File: "reject/a", Message: noExamples}}},
	} {
		t.Run(name, func(t *testing.T) {
			j := newJudges(t)
			code, stdout, _ := execute(t, with(tt.files), append([]string{jsonFlag}, tt.rules...)...)
			if r := decode(t, stdout); code != exitPassed || !reflect.DeepEqual(r.Warnings, tt.want) {
				t.Errorf("exit code %d\n%s", code, stdout)
			}
			code, stdout, _ = execute(t, with(tt.files), tt.rules...)
			if code != exitPassed || strings.Count(stdout, "WARNING     ") != len(tt.want) {
				t.Errorf("exit code %d\n%s", code, stdout)
			}
			for _, w := range tt.want {
				if !strings.Contains(stdout, w.where()+w.Message+"\n") {
					t.Errorf("no %+v in\n%s", w, stdout)
				}
			}
			// As failures, warnings stop the run before it costs anything.
			j.bodies = nil
			code, stdout, _ = execute(t, with(tt.files), append([]string{"-fail-on-warnings"}, tt.rules...)...)
			if len(tt.want) > 0 && (code != exitIncomplete || len(j.bodies) != 0 ||
				strings.Count(stdout, "PROBLEM     ") != len(tt.want)) || len(tt.want) == 0 && code != exitPassed {
				t.Errorf("-fail-on-warnings: exit code %d, %d requests\n%s", code, len(j.bodies), stdout)
			}
		})
	}
}

// TestIgnoredCRDs checks that files and folders that aren't read don't go unnoticed.
func TestIgnoredCRDs(t *testing.T) {
	newJudges(t)
	crds := with(files{"crds/x.yaml.txt": definition, "crds/more/x.yaml": definition, "crds/README.md": "x"})
	code, stdout, _ := execute(t, crds, crdFlag, "crds", jsonFlag, ruleA)
	const message = "it is ignored: CRDs are read only from .yaml, .yml and .json files directly in the -crds folder"
	want := []problem{{File: "crds/more", Message: message}, {File: "crds/x.yaml.txt", Message: message}}
	if r := decode(t, stdout); code != exitPassed || !reflect.DeepEqual(r.Warnings, want) {
		t.Errorf("exit code %d\n%s", code, stdout)
	}
	if code, stdout, _ = execute(t, crds, crdFlag, "crds", "-fail-on-warnings", ruleA); code != exitIncomplete {
		t.Errorf("-fail-on-warnings: exit code %d\n%s", code, stdout)
	}
}

// TestLongLastLines checks files that end with a line that fills the buffers they
// are read with, and without a line break. Such a line once disappeared.
func TestLongLastLines(t *testing.T) {
	pad := func(before, after string, size int) string {
		return before + strings.Repeat("x", size-len(before)-len(after)) + after
	}
	for _, size := range []int{4096, 8192} {
		example := pad(strings.TrimSuffix(jsonMap("VIOLATES-A "), `"}}`), `"}}`, size)
		ruleLine := pad(`{"apiVersion": "policy.devopstoolkit.ai/v1alpha1", "kind": "Rule", "metadata": {"name": "b"}, `+
			`"spec": {"rule": "Text of b.", "match": {"apiGroups": [""]}}, "x": "`, `"}`, size)
		crdLine := pad(`{"apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition", "spec": `+
			`{"group": "apps", "scope": "Cluster", "names": {"kind": "Deployment", "plural": "deployments"}}, `+
			`"x": "`, `"}`, size)
		usable := strings.Replace(definition, "SUBRESOURCES", "", 1)
		for name, tt := range map[string]struct {
			file, content string
			code          int
			want          string
		}{
			"example": {goodFile, configMap + "---\n" + example, exitFailed, "MISMATCH    admit/good.yaml (document 2)"},
			"line of an example": {goodFile, configMap + pad("data: {note: VIOLATES-A ", "}", size), exitFailed,
				"MISMATCH    admit/good.yaml"},
			"rule":           {ruleA, rule("a") + "---\n" + ruleLine, exitIncomplete, "a.yaml: document 2: unknown fields"},
			"line of a rule": {ruleA, rule("a") + pad("x: ", "", size), exitIncomplete, "a.yaml: document 1: unknown fields"},
			"CRD":            {crdFile, usable + "---\n" + crdLine, exitIncomplete, redefines},
			"line of a CRD":  {crdFile, usable + pad("kind: ", "", size), exitIncomplete, `key "kind" already set`},
		} {
			newJudges(t)
			content := with(files{crdFile: usable})
			content[tt.file] = tt.content
			code, stdout, _ := execute(t, content, crdFlag, "crds", ruleA)
			if code != tt.code || !strings.Contains(stdout, tt.want) {
				t.Errorf("%s, %d bytes: exit code %d, want %q in\n%.2000s", name, size, code, tt.want, stdout)
			}
		}
	}
}

// TestCapitals checks that an extension in capitals isn't a way to be ignored.
func TestCapitals(t *testing.T) {
	newJudges(t)
	code, stdout, _ := execute(t, with(files{"examples/admit/z.YAML": configMap + bad}), ruleA)
	if code != exitFailed || !strings.Contains(stdout, "MISMATCH    admit/z.YAML") {
		t.Errorf("exit code %d\n%s", code, stdout)
	}
}

func TestLinks(t *testing.T) {
	outside := t.TempDir()
	secret := filepath.Join(outside, "outside.yaml")
	if err := os.WriteFile(secret, []byte(configMap+"data: {note: OUTSIDE}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const leaves = "the link is broken or leaves the folder with the examples"
	for name, tt := range map[string]struct{ link, target, want string }{
		"inside":            {linkFile, "good.yaml", ""},
		"file outside":      {linkFile, secret, "admit/link.yaml: " + leaves},
		"relative, outside": {linkFile, "../../a.yaml", "admit/link.yaml: " + leaves},
		"device":            {linkFile, "/dev/zero", "admit/link.yaml: " + leaves},
		"broken":            {linkFile, "missing.yaml", "admit/link.yaml: " + leaves},
		"folder in admit":   {"examples/admit/link", "../reject", "admit/link: it has to be a folder, not a file or a link"},
		"misspelled folder": {"examples/rejects", "admit", "rejects: it is neither in admit nor in reject"},
		"folder outside":    {"examples/rejects", outside, "rejects: " + leaves},
	} {
		t.Run(name, func(t *testing.T) {
			j := newJudges(t)
			dir := t.TempDir()
			for file, content := range with(nil) {
				writeFile(t, filepath.Join(dir, file), content)
			}
			if err := os.Symlink(tt.target, filepath.Join(dir, tt.link)); err != nil {
				t.Fatal(err)
			}
			t.Chdir(dir)
			var out, errs strings.Builder
			code := run(t.Context(), []string{"-examples=examples", ruleA}, &out, &errs)
			if tt.want == "" {
				if code != exitPassed {
					t.Errorf("exit code %d\n%s", code, out.String())
				}
			} else if code != exitIncomplete || len(j.bodies) != 0 || !strings.Contains(out.String(), "PROBLEM     "+tt.want) {
				t.Errorf("exit code %d, %d requests, want %q in\n%s", code, len(j.bodies), tt.want, out.String())
			}
		})
	}
	t.Run("admit", func(t *testing.T) {
		newJudges(t)
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, ruleA), rule("a"))
		writeFile(t, filepath.Join(dir, badFile), configMap+bad)
		if err := os.Symlink("reject", filepath.Join(dir, "examples/admit")); err != nil {
			t.Fatal(err)
		}
		t.Chdir(dir)
		var out strings.Builder
		if code := run(t.Context(), []string{"-examples=examples", ruleA}, &out, io.Discard); code != exitIncomplete ||
			!strings.Contains(out.String(), "admit: it has to be a folder") {
			t.Errorf("exit code %d\n%s", code, out.String())
		}
	})
}

// TestBuiltInKinds checks that a CRD can't turn off the namespace exclusions.
func TestBuiltInKinds(t *testing.T) {
	newJudges(t)
	l := loader{crds: &crd.Files{}}
	if kind, err := l.kind(schema.GroupVersionKind{Version: "v1", Kind: "ConfigMap"}); err != nil || !kind.Namespaced {
		t.Errorf("kind = %+v, %v", kind, err)
	}
	redefined := strings.NewReplacer("example.com", "apps", "Namespaced", "Cluster", "Thing", "Deployment",
		"things", "deployments", "SUBRESOURCES", "").Replace(definition)
	code, stdout, _ := execute(t, with(files{crdFile: redefined}), crdFlag, "crds", ruleA)
	if code != exitIncomplete || !strings.Contains(stdout, redefines) {
		t.Errorf("exit code %d\n%s", code, stdout)
	}
}

// TestOutputIsHarmless checks that text from files can't be a command for a CI
// system or change how the output looks, and that JSON still has the data.
func TestOutputIsHarmless(t *testing.T) {
	const hostile = "x ##[error]a ##vso[b]\n::error::c \u202e\u0085\U000e0001\x1b[2J" +
		"\ufe0f\U000e0101\u3164\u2800"
	r := &report{
		Problems: []problem{{File: hostile, Message: hostile}},
		Warnings: []problem{{File: hostile, Message: hostile}},
		Examples: []exampleResult{{File: hostile, Kind: hostile, Name: hostile, Redacted: []string{hostile},
			Runs: []runResult{{Error: hostile, Verdicts: []verdictResult{{Rule: "a", Explanation: hostile}}}}}},
	}
	for _, format := range []string{outputText, outputJSON} {
		var out strings.Builder
		if err := r.write(&out, format); err != nil {
			t.Fatal(err)
		}
		for line := range strings.Lines(out.String()) {
			line = strings.TrimSuffix(line, "\n")
			if strings.Contains(line, "##[") || strings.Contains(line, "##vso[") ||
				strings.HasPrefix(strings.TrimSpace(line), "::") ||
				strings.ContainsFunc(line, func(c rune) bool { return !unicode.IsPrint(c) }) ||
				strings.ContainsAny(line, "\ufe0f\U000e0101\u3164\u2800") {
				t.Errorf("%s: %q", format, line)
			}
		}
		if format == outputJSON {
			if got := decode(t, out.String()).Examples[0]; got.Name != hostile ||
				got.Runs[0].Verdicts[0].Explanation != hostile {
				t.Errorf("the data changed: %+v", got)
			}
		}
	}
	// Names of files can also be in messages about wrong flags.
	_, _, stderr := execute(t, nil, "-x\n::error::y")
	if strings.Contains(stderr, "\n::") {
		t.Errorf("stderr = %s", stderr)
	}
}

const definition = `
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: things.example.com}
spec:
  group: example.com
  scope: Namespaced
  names: {kind: Thing, plural: things}
  versions:
  - {name: v1, served: true, storage: true, SUBRESOURCES schema: {openAPIV3Schema: {type: object, properties: {
      spec: {type: object, properties: {hidden: {type: string, format: password}}}}}}}
`

func TestCustomResource(t *testing.T) {
	const thing = "apiVersion: example.com/v1\nkind: Thing\nmetadata: {name: x}\n" +
		"spec: {hidden: abcdefgh}\nstatus: {note: VIOLATES-A}\n"
	for name, tt := range map[string]struct {
		subresources string
		code         int
	}{
		// Kubernetes maintains the status only where it is a subresource.
		"with status subresource": {"subresources: {status: {}},", exitPassed},
		"status is plain data":    {"", exitFailed},
	} {
		t.Run(name, func(t *testing.T) {
			newJudges(t)
			code, stdout, _ := execute(t, files{
				ruleA: rule("a"), goodFile: thing,
				"examples/crds/things.yaml": strings.Replace(definition, "SUBRESOURCES", tt.subresources, 1),
			}, crdFlag, "examples/crds", ruleA)
			if code != tt.code || !strings.Contains(stdout, "redacted: spec.hidden") {
				t.Errorf("exit code %d\n%s", code, stdout)
			}
		})
	}
}

// TestProblems checks mistakes in files. None of them may cost a request.
func TestProblems(t *testing.T) {
	inSystem := strings.Replace(configMap, "name: cm", "name: cm, namespace: kube-system", 1)
	excluding := strings.Replace(rule("a"), "example.com]", "example.com], namespaces: {exclude: [default]}", 1)
	for name, tt := range map[string]struct {
		files files
		args  []string
		want  string
	}{
		"no rule file": {files{ruleA: ""}, nil, "PROBLEM     a.yaml: stat a.yaml: no such file"},
		"invalid rule": {files{ruleA: strings.Replace(rule("a"), "Text of a.", `""`, 1)}, nil,
			"a.yaml: document 1: spec.rule"},
		"same rule twice": {files{ruleB: rule("a")}, []string{ruleB}, "b.yaml: the rule a is already in a.yaml"},
		"no examples": {files{goodFile: "", badFile: "", "examples/README.md": "x"}, nil,
			"there are no examples in examples"},
		"no folder": {files{goodFile: "", badFile: ""}, nil, "-examples: open examples"},
		"misspelled": {files{"examples/rejects/x.yaml": configMap}, nil,
			"rejects: it is neither in admit nor in reject"},
		"outside": {files{"examples/x.yaml": configMap}, nil,
			"x.yaml: it is neither in admit nor in reject"},
		"file for folder": {files{goodFile: "", "examples/admit": "x"}, nil, "admit: it has to be a folder"},
		"empty file":      {files{goodFile: "# nothing"}, nil, "admit/good.yaml: there is no manifest"},
		"broken YAML":     {files{goodFile: "a: ["}, nil, "admit/good.yaml: document 1: "},
		"no kind": {files{goodFile: "apiVersion: v1"}, nil,
			"admit/good.yaml (document 1): it needs an apiVersion and a kind"},
		"unknown kind": {files{goodFile: configMap + "---\napiVersion: example.com/v1\nkind: Thing"}, nil,
			"admit/good.yaml (document 2): unknown kind Thing in example.com/v1"},
		"list": {files{goodFile: "apiVersion: v1\nkind: List\nitems: []"}, nil, "separate its items"},
		"never judged": {files{goodFile: "apiVersion: v1\nkind: Secret"}, nil,
			"secrets in the API group \"\" and the namespace \"default\" are never judged"},
		"not covered": {files{goodFile: "apiVersion: apps/v1\nkind: Deployment"}, nil,
			"it tests nothing: no rule covers deployments"},
		"excluded": {files{ruleA: excluding}, nil,
			"no rule covers configmaps in the API group \"\" and the namespace \"default\""},
		"system namespace": {files{goodFile: inSystem}, nil,
			"no rule covers"},
		"which rule": {files{ruleB: rule("b")}, []string{ruleB},
			"reject/bad.yaml: several rules are given: move it to reject/<name"},
		"no such rule": {files{"examples/reject/c/x.yaml": configMap}, nil,
			"reject/c: the folder isn't named after one of the given rules"},
		"wrong rule": {files{badFile: "", "examples/reject/b/x.yaml": configMap,
			ruleB: strings.ReplaceAll(rule("b"), `"", `, "")},
			[]string{ruleB}, "it can't be rejected by b, which doesn't cover configmaps"},
		// Skipped content must never look like a pass.
		"JSON objects": {files{"examples/admit/x.json": jsonMap("one") + "\n" + jsonMap("VIOLATES-A")}, nil,
			"admit/x.json: document 1: something follows it"},
		"end marker": {files{goodFile: configMap + "...\n" + configMap + bad}, nil,
			"admit/good.yaml: document 1: something follows it"},
		"end marker in reject": {files{badFile: configMap + bad + "...\n" + configMap}, nil,
			"reject/bad.yaml: document 1: something follows it"},
		"end marker in rules": {files{ruleA: rule("a") + "...\n" + rule("b")}, nil,
			"a.yaml: document 1: something follows it"},
		"no such rule, empty": {files{"examples/reject/c/README.md": "x"}, nil,
			"reject/c: the folder isn't named after one of the given rules"},
		"misspelled in capitals": {files{"examples/Reject/x.yaml": configMap}, nil,
			"Reject: it is neither in admit nor in reject"},
		"no CRDs": {nil, []string{crdFlag, "missing", ruleB}, "-crds: open missing"},
	} {
		t.Run(name, func(t *testing.T) {
			j := newJudges(t)
			// Flags go before the rule files.
			args := append([]string{ruleA}, tt.args...)
			if len(tt.args) > 1 {
				args = append(tt.args[:2:2], ruleA)
			}
			code, stdout, stderr := execute(t, with(tt.files), args...)
			if code != exitIncomplete || !strings.Contains(stdout, tt.want) || stderr != "" {
				t.Errorf("exit code %d, want %q in\n%s%s", code, tt.want, stdout, stderr)
			}
			if len(j.bodies) != 0 {
				t.Errorf("%d requests", len(j.bodies))
			}
		})
	}
}

func TestProblemsAsJSON(t *testing.T) {
	newJudges(t)
	code, stdout, _ := execute(t, with(files{goodFile: "apiVersion: v1\nkind: Secret", badFile: "a: ["}), jsonFlag, ruleA)
	r := decode(t, stdout)
	if code != exitIncomplete || r.Result != resultIncomplete || len(r.Problems) != 2 || r.Problems[0].Document != 1 ||
		r.Problems[1].File != "reject/bad.yaml" || !strings.Contains(stdout, `"examples": []`) {
		t.Errorf("exit code %d\n%s", code, stdout)
	}
}

func TestUsage(t *testing.T) {
	for name, tt := range map[string]struct {
		args []string
		env  [2]string
		want string
	}{
		"no rules":         {nil, [2]string{}, "no rule file"},
		"unknown flag":     {[]string{"-nope", ruleA}, [2]string{}, "-nope"},
		"flag after rules": {[]string{ruleA, "-repeats=2"}, [2]string{}, "flags have to come before"},
		"no folder":        {[]string{"-examples=", ruleA}, [2]string{}, "-examples is required"},
		"output":           {[]string{"-output=xml", ruleA}, [2]string{}, "text or json"},
		"repeats":          {[]string{"-repeats=0", ruleA}, [2]string{}, "at least 1"},
		"environment":      {[]string{ruleA}, [2]string{"DOT_POLICY_REPEATS", "many"}, "DOT_POLICY_REPEATS"},
		"threshold":        {[]string{"-threshold=0", ruleA}, [2]string{}, "-threshold must be"},
		"no key":           {[]string{ruleA}, [2]string{jev.KeyEnv, ""}, "TYPESAFE_API_KEY is not set"},
		"http":             {[]string{"-allow-http=false", ruleA}, [2]string{}, "must be https"},
	} {
		t.Run(name, func(t *testing.T) {
			j := newJudges(t)
			if tt.env[0] != "" {
				t.Setenv(tt.env[0], tt.env[1])
			}
			code, stdout, stderr := execute(t, with(nil), tt.args...)
			if code != exitIncomplete || !strings.Contains(stdout+stderr, tt.want) || len(j.bodies) != 0 {
				t.Errorf("exit code %d, %d requests\n%s%s", code, len(j.bodies), stdout, stderr)
			}
		})
	}
	code, _, stderr := execute(t, nil, "-help")
	if code != exitPassed || !strings.Contains(stderr, "-max-calls") {
		t.Errorf("help: exit code %d\n%s", code, stderr)
	}
}

// TestSettings checks that flags win over the environment, and that both reach the
// judges.
func TestSettings(t *testing.T) {
	j := newJudges(t)
	t.Setenv("DOT_POLICY_JEV_MODEL", "from-env")
	t.Setenv("DOT_POLICY_LLM_MODEL", "from-env")
	t.Setenv("DOT_POLICY_THRESHOLD", "0.95") // above the fake's 0.9
	t.Setenv("DOT_POLICY_REPEATS", "")
	code, stdout, stderr := execute(t, with(files{badFile: ""}), "-llm-model=from-flag", ruleA)
	if code != exitPassed || len(j.bodies) != 2 {
		t.Fatalf("exit code %d, %d requests\n%s%s", code, len(j.bodies), stdout, stderr)
	}
	if !strings.Contains(j.bodies[0], `"model":"from-env"`) || !strings.Contains(j.bodies[1], `"model":"from-flag"`) {
		t.Errorf("requests = %s", j.bodies)
	}
}

func TestPrintable(t *testing.T) {
	if got := printable("é a\n::error::\x1b[2J\u202e"); got != `é a\n::error::\x1b[2J\u202e` {
		t.Errorf("got %s", got)
	}
	if got := printable("a\ufe0f\u3164\U000e0101ü"); got != `a\ufe0f\u3164\U000e0101ü` {
		t.Errorf("got %s", got)
	}
	if got := printable("a ##[error]b ##vso[c] ## [d] [e]"); got != `a ##\x5berror]b ##vso\x5bc] ## [d] [e]` {
		t.Errorf("got %s", got)
	}
}

// TestBundledExample checks that the example in the repository can be used. What
// the real judges say about it is not tested here.
func TestBundledExample(t *testing.T) {
	j := newJudges(t)
	var out, errs strings.Builder
	code := run(t.Context(), []string{"-examples", bundled, jsonFlag, bundled + "/rule.yaml"}, &out, &errs)
	r := decode(t, out.String())
	// The fake judges admit everything.
	if code != exitFailed || r.Summary.Examples != 5 || r.Summary.Mismatched != 2 || len(j.bodies) != 5 {
		t.Errorf("exit code %d\n%s%s", code, out.String(), errs.String())
	}
}
