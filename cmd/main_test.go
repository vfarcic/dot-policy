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
	"bytes"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/envtest"
)

// TestManagerStartsAndStops runs the real binary, so that a dependency update
// that compiles but fails at startup doesn't pass CI. It leaves out
// --leader-elect, which needs a namespace that only a Pod has.
func TestManagerStartsAndStops(t *testing.T) {
	env := &envtest.Environment{
		CRDDirectoryPaths:     []string{filepath.Join("..", "config", "crd", "bases")},
		ErrorIfCRDPathMissing: true,
	}
	t.Cleanup(func() {
		if err := env.Stop(); err != nil {
			t.Errorf("stopping envtest: %v", err)
		}
	})
	if _, err := env.Start(); err != nil {
		t.Fatalf("starting envtest (run through `make test`): %v", err)
	}

	dir := t.TempDir()
	kubeconfig := filepath.Join(dir, "kubeconfig")
	if err := os.WriteFile(kubeconfig, env.KubeConfig, 0o600); err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(dir, "manager")
	if out, err := exec.Command("go", "build", "-o", binary, ".").CombinedOutput(); err != nil {
		t.Fatalf("building the manager: %v\n%s", err, out)
	}

	probeAddr := freeAddr(t)
	var output bytes.Buffer // read only after the process has exited
	manager := exec.Command(binary,
		"--kubeconfig="+kubeconfig,
		"--health-probe-bind-address="+probeAddr,
		"--metrics-bind-address=127.0.0.1:0")
	manager.Stdout, manager.Stderr = &output, &output
	if err := manager.Start(); err != nil {
		t.Fatal(err)
	}
	var exitErr error
	exited := make(chan struct{})
	go func() {
		exitErr = manager.Wait()
		close(exited)
	}()
	fail := func(problem string) {
		t.Helper()
		_ = manager.Process.Kill()
		<-exited
		t.Fatalf("%s (%v), output:\n%s", problem, exitErr, output.String())
	}

	timeout := time.After(30 * time.Second)
	for _, path := range []string{"/healthz", "/readyz"} {
		for !responds("http://" + probeAddr + path) {
			select {
			case <-exited:
				fail("the manager exited before " + path + " succeeded")
			case <-timeout:
				fail(path + " didn't succeed in time")
			case <-time.After(100 * time.Millisecond):
			}
		}
	}

	if err := manager.Process.Signal(syscall.SIGTERM); err != nil {
		fail("sending SIGTERM: " + err.Error())
	}
	select {
	case <-exited:
		if exitErr != nil {
			fail("the manager didn't stop cleanly")
		}
	case <-time.After(30 * time.Second):
		fail("the manager didn't stop after SIGTERM")
	}
}

func responds(url string) bool {
	client := http.Client{Timeout: time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

func freeAddr(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	return listener.Addr().String()
}
