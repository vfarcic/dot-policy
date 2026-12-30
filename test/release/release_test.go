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
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"sigs.k8s.io/yaml"
)

const (
	image = "owner/image"
	chart = "owner/chart"

	pending = "hack/nothing-released-yet"

	imageDigest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	chartDigest = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
)

// registry has the revision of every tag of every repository. It answers like ghcr.io,
// which denies access to what doesn't exist, and lists two tags at a time.
type registry struct {
	tags   map[string]map[string]string
	denied []string // repositories that can't be read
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
		if g.tags[repository] == nil || slices.Contains(g.denied, repository) ||
			user != "somebody" || password != "password" {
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
	first    bool // FIRST_RELEASE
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
	r.git("remote", "add", "origin", r.dir)
	r.commit("feat: everything", "cmd/main.go")
	return r
}

// neverReleased returns the commit that has the file.
func (r *repository) neverReleased() string {
	r.Helper()
	r.write(pending, "x")
	return r.commit("chore: nothing was released")
}

// released deletes the file on main.
func (r *repository) released() {
	r.Helper()
	r.git("rm", "--quiet", pending)
	r.commit("chore: the first release happened")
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
	// A process that another test starts meanwhile would inherit the open file for a moment,
	// and Linux doesn't run files that are open for writing ("text file busy").
	syscall.ForkLock.RLock()
	err := os.WriteFile(path, []byte(content), 0o755)
	syscall.ForkLock.RUnlock()
	if err != nil {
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
		"REGISTRY_USER=somebody", "REGISTRY_PASSWORD=password",
		fmt.Sprintf("FIRST_RELEASE=%t", r.first))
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

func (r *repository) succeeds(arguments ...string) {
	r.Helper()
	if output, err := r.script(arguments...); err != nil {
		r.Errorf("%v: %v\n%s", arguments, err, output)
	}
}

func (r *repository) fails(why string, arguments ...string) {
	r.Helper()
	if output, err := r.script(arguments...); err == nil {
		r.Errorf("%s: %v succeeds\n%s", why, arguments, output)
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
		{"release notes in the text", after, "chore(deps): x\n\nfeat!: y\nBREAKING CHANGE: z", "go.mod", version("1.4.3")},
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
	first := r.neverReleased()
	r.fails("an unconfirmed first release", "plan")
	r.first = true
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
	r.first = false
	r.fails("a first release that wasn't recorded", "plan")
	r.released()
	r.expect(nothing)

	// Two merges, one with documentation, of which only the last run happens.
	r.commit("feat: y", "cmd/main.go")
	r.commit("docs: z", "README.md")
	r.expect(version("0.2.0"))
	r.publish("0.2.0", r.git("rev-parse", "HEAD"), image, chart)
	// The run of an older commit is repeated, because attesting failed.
	r.git("checkout", "--quiet", second)
	r.expect("publish=false\nversion=0.1.1\nchart_digest=" + chartDigest + "\nimage_digest=" + imageDigest + "\n")
	// Another one waited until a newer commit was published.
	r.git("checkout", "--quiet", "main~1")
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
		r.fails(name, "plan")
	}
}

// TestDenied: what can't be read isn't the same as what doesn't exist.
func TestDenied(t *testing.T) {
	t.Parallel()
	r := start(t)
	r.publish("0.1.0", r.git("rev-parse", "HEAD"), image, chart)
	r.commit("fix: x", "cmd/main.go")
	for _, denied := range [][]string{{image, chart}, {chart}, {image}} {
		r.registry.denied = denied
		r.fails(fmt.Sprintf("no access to %v", denied), "plan")
	}
	r.registry.denied = nil
	r.expect(version("0.1.1"))
}

// TestFirstReleaseIsOver: once the file is deleted on main, confirming a first release
// again changes nothing, also if the run that did it is repeated with its old commit.
// Until then, only the registry's answers protect published versions.
func TestFirstReleaseIsOver(t *testing.T) {
	t.Parallel()
	r := start(t)
	first := r.neverReleased()
	r.first = true
	r.succeeds("plan")
	r.succeeds("check", "image", "0.1.0")
	r.publish("0.1.0", first, image, chart)
	r.released()
	// What actions/checkout does for an old commit.
	r.git("update-ref", "refs/remotes/origin/main", first)
	for _, commit := range []string{"main", first} {
		r.git("checkout", "--quiet", commit)
		for _, denied := range [][]string{{image, chart}, {chart}, {image}} {
			r.registry.denied = denied
			for _, name := range denied {
				r.fails(fmt.Sprintf("%s, no access to %v", commit, denied), "check", strings.TrimPrefix(name, "owner/"), "0.1.0")
			}
			if commit == "main" {
				r.commit("fix: x", "cmd/main.go")
			}
			r.fails(fmt.Sprintf("%s, no access to %v", commit, denied), "plan")
		}
	}
	r.registry.denied = nil
	r.expect("publish=false\nversion=0.1.0\nchart_digest=" + chartDigest + "\nimage_digest=" + imageDigest + "\n")
	r.git("remote", "set-url", "origin", filepath.Join(r.dir, "missing"))
	r.fails("main can't be read", "plan")
}

// TestTagNamedMain: Git prefers a tag to a branch of the same name. One on an old commit,
// which still has the file, must not allow another first release.
func TestTagNamedMain(t *testing.T) {
	t.Parallel()
	r := start(t)
	first := r.neverReleased()
	r.publish("0.1.0", first, image, chart)
	r.released()
	r.git("tag", "main", first)
	r.git("checkout", "--quiet", first)
	r.first = true
	r.registry.denied = []string{image, chart}
	r.fails("a tag named main", "plan")
	r.fails("a tag named main", "check", "image", "0.1.0")
	r.fails("a tag named main", "check", "chart", "0.1.0")
}

func TestCheck(t *testing.T) {
	t.Parallel()
	r := start(t)
	r.neverReleased()
	r.fails("a first release that nobody confirmed", "check", "image", "0.1.0")
	r.first = true
	r.succeeds("check", "image", "0.1.0")
	r.publish("0.1.0", "x", image)
	r.succeeds("check", "chart", "0.1.0")
	r.fails("an image that exists", "check", "image", "0.1.0")
	r.first = false
	r.released()
	r.publish("0.1.0", "x", chart)
	r.fails("a chart that exists", "check", "chart", "0.1.0")
	r.succeeds("check", "image", "0.1.1")
	r.succeeds("check", "chart", "0.1.1")
	r.registry.denied = []string{chart}
	r.fails("a registry that denies access", "check", "chart", "0.1.1")
	r.registry.broken = true
	r.fails("a broken registry", "check", "image", "0.1.1")
}

// TestWorkflow: the job that may write packages runs nothing that isn't pinned, and
// checks before it pushes.
func TestWorkflow(t *testing.T) {
	t.Parallel()
	content, err := os.ReadFile("../../.github/workflows/publish.yml")
	if err != nil {
		t.Fatal(err)
	}
	var workflow struct {
		Jobs map[string]struct {
			Concurrency map[string]string
			Permissions map[string]string
			Steps       []struct{ Uses, Run string }
		}
	}
	if err := yaml.Unmarshal(content, &workflow); err != nil {
		t.Fatal(err)
	}
	for name, job := range workflow.Jobs {
		for permission, access := range job.Permissions {
			if access == "write" && name != "publish" {
				t.Errorf("%s may write %s", name, permission)
			}
		}
	}
	publish := workflow.Jobs["publish"]
	if publish.Concurrency["queue"] != "max" {
		t.Error("a waiting run can be cancelled")
	}
	pushes := 0
	for _, step := range publish.Steps {
		if strings.HasPrefix(step.Uses, "./") || strings.Contains(step.Run, "devbox ") {
			t.Errorf("the publishing job uses %q %q", step.Uses, step.Run)
		}
		for push, check := range map[string]string{
			"--push": `release.sh check image "$VERSION"`, "helm push": `release.sh check chart "$VERSION"`,
		} {
			before, _, ok := strings.Cut(step.Run, push)
			if !ok {
				continue
			}
			pushes++
			if !strings.Contains(before, check) {
				t.Errorf("no %s before %s", check, push)
			}
		}
	}
	if pushes != 2 {
		t.Errorf("found %d pushes", pushes)
	}
}

// TestUpgradeTest: test/chart/install.sh may only skip upgrades from the published chart
// before the first release. Everything it could start is replaced.
func TestUpgradeTest(t *testing.T) {
	t.Parallel()
	scripts := map[string]string{}
	for _, name := range []string{"install.sh", "debug.sh"} {
		script, err := os.ReadFile("../chart/" + name)
		if err != nil {
			t.Fatal(err)
		}
		scripts[name] = string(script)
	}
	const (
		missing = `Error: GET "https://ghcr.io/v2/x/tags/list": response status code 404: name unknown`
		denied  = `Error: GET "https://ghcr.io/token": response status code 403: denied: denied`
		skipped = "Upgrades weren't tested"
		unread  = "The published chart can't be read"
		read    = "doesn't say which commit" // the step after reading it
	)
	for _, c := range []struct {
		name, answer string
		failures     int
		pending      bool
		want         string
	}{
		{"missing before the first release", missing, 5, true, skipped},
		{"private before the first release", denied, 5, true, skipped},
		{"missing after it", missing, 5, false, unread},
		{"denied after it", denied, 5, false, unread},
		{"denied for a moment before it", denied, 4, true, read},
		{"denied for a moment after it", denied, 4, false, read},
		{"another error", "Error: mkdir /x: permission denied", 5, true, unread},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			r := &repository{T: t, dir: dir}
			for name, script := range scripts {
				r.write("test/chart/"+name, script)
			}
			if c.pending {
				r.write(pending, "x")
			}
			for _, name := range []string{"kind", "kubectl", "docker"} {
				r.write("bin/"+name, "#!/bin/sh\nexit 1\n")
			}
			r.write("bin/sleep", "#!/bin/sh\n")
			r.write("bin/yq", "#!/bin/sh\necho null\n")
			r.write("bin/helm", fmt.Sprintf(`#!/bin/sh
echo x >>%[1]q
[ "$(wc -l <%[1]q)" -gt %[2]d ] && exit 0
echo '%[3]s' >&2
exit 1
`, filepath.Join(dir, "calls"), c.failures, c.answer))
			command := exec.Command(filepath.Join(dir, "test/chart/install.sh"), "published")
			command.Env = append(os.Environ(), "PATH="+filepath.Join(dir, "bin")+":"+os.Getenv("PATH"),
				"GITHUB_ACTIONS=true", "RUNNER_ENVIRONMENT=github-hosted")
			output, err := command.CombinedOutput()
			if (err == nil) != (c.want == skipped) || !strings.Contains(string(output), c.want) {
				t.Errorf("%v, want %q in\n%s", err, c.want, output)
			}
			if calls, _ := os.ReadFile(filepath.Join(dir, "calls")); strings.Count(string(calls), "x") != 5 {
				t.Errorf("tried %d times", strings.Count(string(calls), "x"))
			}
		})
	}
}

// TestInstallHelm: CI installs the real one.
func TestInstallHelm(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("something else"))
	}))
	t.Cleanup(server.Close)
	target := t.TempDir()
	command := exec.Command("../../hack/install-helm.sh", target)
	command.Env = append(os.Environ(), "HELM_DOWNLOADS="+server.URL)
	output, err := command.CombinedOutput()
	if err == nil || !strings.Contains(string(output), "checksum") {
		t.Errorf("a download with another checksum: %v\n%s", err, output)
	}
	if files, err := os.ReadDir(target); err != nil || len(files) > 0 {
		t.Errorf("%v, installed %v", err, files)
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
