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

// Package release tests hack/release.sh with a repository and a registry of its own.
package release

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const (
	image = "owner/image"
	chart = "owner/chart"

	imageDigest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	chartDigest = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
)

// registry has the revision of every tag of every repository. It answers like ghcr.io,
// which denies access to what doesn't exist, and lists two tags at a time.
type registry struct {
	tags   map[string]map[string]string
	broken bool
}

func (g *registry) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	answer := func(value any) { _ = json.NewEncoder(w).Encode(value) }
	if g.broken {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	if user, password, _ := r.BasicAuth(); r.URL.Path == "/token" {
		repository := strings.Split(r.URL.Query().Get("scope"), ":")[1]
		if g.tags[repository] == nil || user != "somebody" || password != "password" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		answer(map[string]string{"token": "t"})
		return
	}
	if r.Header.Get("Authorization") != "Bearer t" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	for repository, revisions := range g.tags {
		path, ok := strings.CutPrefix(r.URL.Path, "/v2/"+repository+"/")
		if !ok {
			continue
		}
		if path == "tags/list" {
			var tags []string
			for tag := range revisions {
				if tag > r.URL.Query().Get("last") {
					tags = append(tags, tag)
				}
			}
			slices.Sort(tags)
			if len(tags) > 2 {
				tags = tags[:2]
				w.Header().Set("Link", `</v2/next>; rel="next"`)
			}
			answer(map[string]any{"tags": tags})
			return
		}
		if revision, ok := revisions[strings.TrimPrefix(path, "manifests/")]; ok {
			digest := imageDigest
			if repository == chart {
				digest = chartDigest
			}
			w.Header().Set("Docker-Content-Digest", digest)
			answer(map[string]any{"annotations": map[string]string{"org.opencontainers.image.revision": revision}})
			return
		}
	}
	w.WriteHeader(http.StatusNotFound)
}

type repository struct {
	*testing.T
	dir      string
	registry *registry
	url      string
}

func start(t *testing.T) *repository {
	t.Helper()
	g := &registry{tags: map[string]map[string]string{}}
	server := httptest.NewServer(g)
	t.Cleanup(server.Close)
	r := &repository{T: t, dir: t.TempDir(), registry: g, url: server.URL}
	r.git("init", "--quiet", "--initial-branch=main")
	for from, to := range map[string]string{
		"../../hack/release.sh": "hack/release.sh", "../../.dockerignore": ".dockerignore",
	} {
		content, err := os.ReadFile(from)
		if err != nil {
			t.Fatal(err)
		}
		r.write(to, string(content))
	}
	if err := os.CopyFS(filepath.Join(r.dir, "charts/dot-policy"), os.DirFS("../../charts/dot-policy")); err != nil {
		t.Fatal(err)
	}
	r.commit("feat: everything", "cmd/main.go")
	return r
}

func (r *repository) git(arguments ...string) string {
	r.Helper()
	command := exec.Command("git", append([]string{"-c", "user.name=x", "-c", "user.email=x@example.com",
		"-c", "commit.gpgsign=false"}, arguments...)...)
	command.Dir = r.dir
	command.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
	output, err := command.CombinedOutput()
	if err != nil {
		r.Fatalf("git %v: %v\n%s", arguments, err, output)
	}
	return strings.TrimSpace(string(output))
}

func (r *repository) write(file, content string) {
	r.Helper()
	path := filepath.Join(r.dir, file)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		r.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o755); err != nil {
		r.Fatal(err)
	}
}

// commit changes the files and returns the commit.
func (r *repository) commit(message string, files ...string) string {
	r.Helper()
	for _, file := range files {
		content, _ := os.ReadFile(filepath.Join(r.dir, file))
		r.write(file, string(content)+"\n# "+message)
	}
	r.git("add", ".")
	r.git("commit", "--quiet", "--message", message)
	return r.git("rev-parse", "HEAD")
}

// publish pretends that a commit was published.
func (r *repository) publish(version, commit string, repositories ...string) {
	for _, name := range repositories {
		if r.registry.tags[name] == nil {
			r.registry.tags[name] = map[string]string{}
		}
		r.registry.tags[name][version] = commit
	}
}

func (r *repository) script(arguments ...string) (string, error) {
	command := exec.Command(filepath.Join(r.dir, "hack/release.sh"), arguments...)
	command.Dir = r.dir
	command.Env = append(os.Environ(), "RELEASE_REGISTRY="+r.url, "RELEASE_IMAGE="+image, "RELEASE_CHART="+chart,
		"REGISTRY_USER=somebody", "REGISTRY_PASSWORD=password", "CONFIRM_AFTER=0")
	command.Stderr = r.Output()
	output, err := command.Output()
	return string(output), err
}

func (r *repository) expect(want string) {
	r.Helper()
	if got, err := r.script("plan"); err != nil || got != want {
		r.Errorf("%v\n%swant\n%s", err, got, want)
	}
}

func version(v string) string { return "publish=true\nversion=" + v + "\nimage_digest=\n" }

const nothing = "publish=false\n"

func TestVersions(t *testing.T) {
	t.Parallel()
	const before, after, apiFile, feature = "0.4.2", "1.4.2", "api/x.go", "feat: x"
	for _, c := range []struct {
		name, latest, message, file, want string
	}{
		{"a dependency", before, "chore(deps): update x", "go.mod", version("0.4.3")},
		{"a feature", before, "feat(prd-1): add x", "internal/x.go", version("0.5.0")},
		{"a breaking change before 1.0.0", before, "fix!: remove x", apiFile, version("0.5.0")},
		{"a feature after 1.0.0", after, "feat: add x", "charts/dot-policy/values.yaml", version("1.5.0")},
		{"a breaking change after 1.0.0", after, "feat(api)!: remove x", apiFile, version("2.0.0")},
		{"a breaking change in the text", after, "fix: x\n\nBREAKING CHANGE: y", apiFile, version("2.0.0")},
		{"a message without a type", "0.4.9", "featuring: x `touch y` $(touch y)", "Dockerfile", version("0.4.10")},
		{"documentation", before, "feat!: x", "README.md", nothing},
		{"documentation of the chart", before, "docs: x", "charts/dot-policy/README.md", nothing},
		{"a test", before, feature, "internal/x_test.go", nothing},
		{"another program", before, feature, "cmd/rule-test/x.go", nothing},
		{"a workflow", before, feature, ".github/workflows/x.yml", nothing},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			r := start(t)
			first := r.git("rev-parse", "HEAD")
			// More than a page, and in another order as text.
			for _, old := range []string{"0.0.9", "0.0.10", "0.1.0", "0.2.0"} {
				r.publish(old, "old", image, chart)
			}
			r.publish(c.latest, first, image, chart)
			r.publish("latest", first, image, chart)
			r.commit(c.message, c.file)
			r.expect(c.want)
		})
	}
}

func TestRuns(t *testing.T) {
	t.Parallel()
	r := start(t)
	first := r.git("rev-parse", "HEAD")
	r.expect(version("0.1.0")) // from Chart.yaml

	// The run failed after the image.
	r.publish("0.1.0", first, image)
	r.expect("publish=true\nversion=0.1.0\nimage_digest=" + imageDigest + "\n")
	// Another merge comes before it is repeated. It must not use the image of the first.
	second := r.commit("fix: x", "cmd/main.go")
	r.expect(version("0.1.1"))
	r.publish("0.1.1", second, image, chart)
	// Repeated after everything was published: only what comes after the chart is done.
	r.expect("publish=false\nversion=0.1.1\nchart_digest=" + chartDigest + "\nimage_digest=" + imageDigest + "\n")

	// Two merges, one with documentation, of which only the last run happens.
	r.commit("feat: y", "cmd/main.go")
	r.commit("docs: z", "README.md")
	r.expect(version("0.2.0"))
	r.publish("0.2.0", r.git("rev-parse", "HEAD"), image, chart)
	// The run of an older commit is repeated.
	r.git("checkout", "--quiet", second)
	r.expect(nothing)
	r.git("checkout", "--quiet", "main")

	// A merge commit counts as what it brings.
	r.git("checkout", "--quiet", "-b", "branch")
	r.commit("feat: branch", "internal/branch.go")
	r.git("checkout", "--quiet", "main")
	r.commit("fix: main", "internal/main.go")
	r.git("merge", "--quiet", "--no-ff", "--message", "Merge branch", "branch")
	r.expect(version("0.3.0"))

	// Chart.yaml can ask for more.
	content, err := os.ReadFile(filepath.Join(r.dir, "charts/dot-policy/Chart.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	r.write("charts/dot-policy/Chart.yaml", strings.Replace(string(content), "\nversion: 0.1.0", "\nversion: 1.0.0", 1))
	r.commit("chore: 1.0.0")
	r.expect(version("1.0.0"))

	for name, change := range map[string]func(){
		"an unknown commit": func() { r.publish("0.2.1", strings.Repeat("0", 40), image, chart) },
		"a broken registry": func() { r.registry.broken = true },
	} {
		change()
		if output, err := r.script("plan"); err == nil {
			t.Errorf("%s: %s", name, output)
		}
	}
}

// TestNames: the script and the workflow each say where the image and the chart are, and
// the chart says where its image is.
func TestNames(t *testing.T) {
	t.Parallel()
	for file, texts := range map[string][]string{
		"../../hack/release.sh": {
			":-https://ghcr.io}", ":-vfarcic/dot-policy}", ":-vfarcic/charts/dot-policy}",
		},
		"../../.github/workflows/publish.yml": {
			"IMAGE: ghcr.io/vfarcic/dot-policy\n", "CHARTS: ghcr.io/vfarcic/charts\n",
		},
		"../../charts/dot-policy/values.yaml": {"repository: ghcr.io/vfarcic/dot-policy\n"},
		"../chart/install.sh":                 {"published_chart=oci://ghcr.io/vfarcic/charts/dot-policy\n"},
	} {
		content, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, text := range texts {
			if !strings.Contains(string(content), text) {
				t.Errorf("%s has no %q", file, text)
			}
		}
	}
	// The workflow's variables must not change what the script does.
	workflow, err := os.ReadFile("../../.github/workflows/publish.yml")
	if err != nil || strings.Contains(string(workflow), "RELEASE_") {
		t.Errorf("%v, or the workflow sets a variable of the script", err)
	}
}

func TestPackage(t *testing.T) {
	t.Parallel()
	r := start(t)
	target := t.TempDir()
	if output, err := r.script("package", "1.2.3", imageDigest, target); err != nil {
		t.Fatalf("%v\n%s", err, output)
	}
	file := filepath.Join(target, "dot-policy-1.2.3.tgz")
	rendered, err := exec.Command("helm", "template", "x", file).CombinedOutput()
	want := "image: ghcr.io/vfarcic/dot-policy:1.2.3@" + imageDigest
	if err != nil || !strings.Contains(string(rendered), want) {
		t.Errorf("%v, no %s", err, want)
	}
	shown, err := exec.Command("helm", "show", "chart", file).CombinedOutput()
	want = "org.opencontainers.image.revision: " + r.git("rev-parse", "HEAD")
	if err != nil || !strings.Contains(string(shown), want) {
		t.Errorf("%v, no %s in\n%s", err, want, shown)
	}
	if files, err := exec.Command("tar", "tzf", file).Output(); err != nil || strings.Contains(string(files), "/ci/") {
		t.Errorf("%v, files:\n%s", err, files)
	}
	if status := r.git("status", "--porcelain"); status != "" {
		t.Errorf("packaging changed the repository:\n%s", status)
	}
	for _, arguments := range [][]string{
		{"package", "latest", imageDigest, target}, {"package", "1.2.3", "sha256:1", target},
	} {
		if _, err := r.script(arguments...); err == nil {
			t.Errorf("%v is accepted", arguments)
		}
	}
}
