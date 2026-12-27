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

// Package evaluation tests hack/evaluate-cluster.sh with tools that only write down how they
// are called. It needs no cluster and no Docker.
package evaluation

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	jevKey = "jev-key-for-tests"
	llmKey = "llm-key-for-tests"
)

type result struct {
	code       int
	log        string
	state, out string
	calls      []string
	work       []string // folders in bin/ that are left
}

func (r result) exists(name string) bool {
	_, err := os.Stat(filepath.Join(r.state, name))
	return err == nil
}

// clean checks that nothing of the run is left.
func (r result) clean(t *testing.T) {
	t.Helper()
	images, _ := filepath.Glob(filepath.Join(r.state, "image-*"))
	if r.exists("cluster") || len(images) > 0 || len(r.work) > 0 {
		t.Errorf("cluster: %v, images: %v, folders: %v\n%s", r.exists("cluster"), images, r.work, r.log)
	}
}

// start runs the script. stop is optional and gets the process once a tool waits.
func start(t *testing.T, stop func(*os.Process), environment []string, args ...string) result {
	t.Helper()
	tools, r := t.TempDir(), result{state: t.TempDir(), out: filepath.Join(t.TempDir(), "results")}
	tool, err := filepath.Abs("testdata/tool.sh")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"docker", "kind", "kubectl", "helm", "make", "go"} {
		if err := os.Symlink(tool, filepath.Join(tools, name)); err != nil {
			t.Fatal(err)
		}
	}
	var log bytes.Buffer
	command := exec.Command("../../hack/evaluate-cluster.sh", append(args, "--out", r.out)...)
	command.Env = append(os.Environ(), "PATH="+tools+":"+os.Getenv("PATH"), "STATE="+r.state,
		"TYPESAFE_API_KEY=", "OPENAI_API_KEY=", "KUBECONFIG=/the/users/config")
	command.Env = append(command.Env, environment...)
	command.Stdout, command.Stderr = &log, &log
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} // to interrupt all of it, like a terminal
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	if stop != nil {
		for range 600 {
			if r.exists("waiting") {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		stop(command.Process)
	}
	err = command.Wait()
	if exit, ok := errors.AsType[*exec.ExitError](err); ok {
		r.code = exit.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	r.log = log.String()
	calls, _ := os.ReadFile(filepath.Join(r.state, "calls"))
	r.calls = strings.Split(strings.TrimSpace(string(calls)), "\n")
	if match := regexp.MustCompile(`dot-policy-eval-[0-9a-f]{8}`).FindString(string(calls)); match != "" {
		r.work, _ = filepath.Glob("../../bin/" + match + "*")
	}
	return r
}

func withKeys(more ...string) []string {
	return append([]string{"TYPESAFE_API_KEY=" + jevKey, "OPENAI_API_KEY=" + llmKey}, more...)
}

func TestSucceeds(t *testing.T) {
	t.Parallel()
	r := start(t, nil, withKeys(), "--real-judges", "--scenarios", "scoped:2,without-llm-50,audit")
	if r.code != 0 {
		t.Fatalf("exit code %d\n%s", r.code, r.log)
	}
	r.clean(t)
	runs := 0
	for _, call := range r.calls {
		tool, _, _ := strings.Cut(call, " ")
		usesCluster := tool == "kubectl" || tool == "helm" || strings.HasPrefix(call, "kind create") ||
			strings.HasPrefix(call, "kind delete")
		if usesCluster && !strings.Contains(call, "--kubeconfig ") {
			t.Errorf("the kubeconfig isn't named: %s", call)
		}
		if strings.Contains(call, jevKey) || strings.Contains(call, llmKey) || strings.Contains(call, "/the/users/config") {
			t.Errorf("a key or the user's kubeconfig is an argument: %s", call)
		}
		if strings.HasPrefix(call, "client admission") {
			runs++
		}
	}
	if runs != 3 {
		t.Errorf("%d runs", runs)
	}
	if r.exists("got-keys") {
		t.Error("a tool got the keys in its environment")
	}
	secret, err := os.ReadFile(filepath.Join(r.state, "secret"))
	if err != nil || !bytes.Contains(secret, []byte(jevKey)) || !bytes.Contains(secret, []byte(llmKey)) {
		t.Errorf("the Secret doesn't have the keys: %v", err)
	}
	applied, _ := os.ReadFile(filepath.Join(r.state, "applied"))
	for _, want := range []string{
		"-max-calls=100", "-max-cost=0.10", "https://api.typesafe.ai/v1", "https://api.openai.com/v1",
	} {
		if !bytes.Contains(applied, []byte(want)) {
			t.Errorf("the meter has no %s", want)
		}
	}
	if strings.Contains(r.log, jevKey) || strings.Contains(r.log, llmKey) {
		t.Error("a key is in the output")
	}
}

// TestFakeByDefault: without the option, keys that are set aren't used.
func TestFakeByDefault(t *testing.T) {
	t.Parallel()
	r := start(t, nil, withKeys(), "--scenarios", "six")
	secret, _ := os.ReadFile(filepath.Join(r.state, "secret"))
	applied, _ := os.ReadFile(filepath.Join(r.state, "applied"))
	if r.code != 0 || bytes.Contains(secret, []byte(jevKey)) || bytes.Contains(applied, []byte("https://")) {
		t.Errorf("exit code %d\n%s", r.code, r.log)
	}
	r.clean(t)
}

func TestFails(t *testing.T) {
	for name, step := range map[string]string{
		"build": "^docker build", "create": "^kind create", "install": "^helm",
		"run": "^client admission", "summary": "^client summary",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := start(t, nil, []string{"FAIL_ON=" + step}, "--scenarios", "six")
			if r.code == 0 || !strings.Contains(r.log, "=== Failed after") {
				t.Errorf("exit code %d\n%s", r.code, r.log)
			}
			r.clean(t)
			_, err := os.Stat(filepath.Join(r.out, "failure.log"))
			if hasCluster := name != "build"; (err == nil) != hasCluster {
				t.Errorf("failure.log: %v", err)
			}
		})
	}
}

func TestInterrupted(t *testing.T) {
	for name, step := range map[string]string{"create": "^kind create", "run": "^client admission"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			interrupt := func(p *os.Process) { _ = syscall.Kill(-p.Pid, syscall.SIGINT) }
			r := start(t, interrupt, []string{"WAIT_ON=" + step}, "--scenarios", "six")
			if r.code != 130 {
				t.Errorf("exit code %d\n%s", r.code, r.log)
			}
			r.clean(t)
		})
	}
}

func TestKeeps(t *testing.T) {
	t.Parallel()
	r := start(t, nil, nil, "--scenarios", "six", "--keep")
	if r.code != 0 || !r.exists("cluster") || len(r.work) != 1 {
		t.Fatalf("exit code %d, folders %v\n%s", r.code, r.work, r.log)
	}
	cluster, err := os.ReadFile(filepath.Join(r.state, "cluster"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"kind delete cluster --name " + strings.TrimSpace(string(cluster)) + " --kubeconfig ",
		"docker image rm dot-policy:", "rm -rf ",
	} {
		if !strings.Contains(r.log, want) {
			t.Errorf("the output doesn't say %q", want)
		}
	}
	if err := os.RemoveAll(r.work[0]); err != nil {
		t.Error(err)
	}
}

func TestDeletesResultsWithKeys(t *testing.T) {
	t.Parallel()
	// The summary is written last.
	r := start(t, nil, withKeys("RESULT=x"+llmKey), "--real-judges", "--scenarios", "six")
	if _, err := os.Stat(r.out); r.code == 0 || !errors.Is(err, os.ErrNotExist) {
		t.Errorf("exit code %d, results: %v", r.code, err)
	}
	r.clean(t)
}

func TestRefuses(t *testing.T) {
	for name, args := range map[string][]string{
		"no keys": {"--real-judges"}, "calls": {"--max-calls", "0"}, "cost": {"--max-cost", "-1"}, "option": {"--max"},
	} {
		r := start(t, nil, nil, args...)
		if r.code == 0 || len(r.work) > 0 || r.exists("cluster") {
			t.Errorf("%s: exit code %d\n%s", name, r.code, r.log)
		}
	}
}
