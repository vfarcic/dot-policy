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

package chart

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	authenticationv1 "k8s.io/api/authentication/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/tools/clientcmd"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"
	"sigs.k8s.io/controller-runtime/pkg/client"

	policyv1alpha1 "github.com/vfarcic/dot-policy/api/v1alpha1"
)

func buildManager(t *testing.T) string {
	t.Helper()
	manager := filepath.Join(t.TempDir(), "manager")
	if output, err := run("go", "build", "-o", manager, "../../cmd"); err != nil {
		t.Fatalf("building the manager: %v\n%s", err, output)
	}
	return manager
}

// TestStarts installs the chart under another name and runs what its Pods would.
// TestFromConfig does the same with config/.
func TestStarts(t *testing.T) {
	const release = "other"
	deleteCRDs := func() {
		for _, name := range crds {
			deleteCRD(t, name)
		}
	}
	deleteCRDs() // from other tests, which belong to another release
	helm(t, "install", release, chart, "--set=policyReports.installCRDs=true")
	t.Cleanup(func() {
		helm(t, "uninstall", release)
		deleteCRDs()
	})
	testStarts(t, parse(t, helm(t, "get", "manifest", release)), namespace)
}

// testStarts runs two replicas of the real manager with the arguments of the Deployment,
// the permissions of its ServiceAccount and the variables that Kubernetes sets for its
// Services, until a rule is enforced. The objects have to be installed. What is missing
// is what a Pod adds: the image, the file system and the network.
func testStarts(t *testing.T, objects map[string]*object, namespace string) {
	t.Helper()
	pod, _, err := unstructured.NestedMap(objects[deployment].Object, "spec", "template", "spec")
	if err != nil {
		t.Fatal(err)
	}
	if links, ok := pod["enableServiceLinks"].(bool); !ok || links {
		t.Error("Kubernetes sets variables for Services, which look like those of the manager")
	}
	arguments, _, err := unstructured.NestedStringSlice(container(t, objects), "args")
	if err != nil {
		t.Fatal(err)
	}
	judges := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"answers": {"R1": {"type": "noul", "noul": 0.9}}}`))
	}))
	defer judges.Close()
	account, _ := pod["serviceAccountName"].(string)
	arguments = append(slices.Clone(arguments),
		"--kubeconfig="+accountKubeconfig(t, namespace, account), "--namespace="+namespace,
		"--metrics-bind-address=127.0.0.1:0", "--allow-http", "--jev-url="+judges.URL, "--llm-url="+judges.URL)
	// Set although the Deployment prevents it: other manifests may not.
	variables := append(serviceLinks(t, objects, namespace), "TYPESAFE_API_KEY=k", "OPENAI_API_KEY=k")

	rule := &policyv1alpha1.Rule{Name: "starts", Spec: policyv1alpha1.RuleSpec{
		Rule: ruleText, Mode: policyv1alpha1.EnforceMode,
		Match: policyv1alpha1.RuleMatch{APIGroups: []string{""}, Resources: []string{"limitranges"}},
	}}
	eventually(t, "the CRD", func() error { return k8s.Create(t.Context(), rule) })
	defer func() {
		if err := k8s.Delete(context.Background(), rule); err != nil {
			t.Error(err)
		}
	}()

	manager := buildManager(t)
	replicas := []*replica{
		startReplica(t, manager, arguments, variables), startReplica(t, manager, arguments, variables),
	}
	// All at once, because none of them may have exited.
	eventually(t, "two ready replicas and an enforced and audited rule", func() error {
		for _, r := range replicas {
			select {
			case <-r.exited:
				t.Fatal("a replica exited")
			default:
			}
			if err := r.ready(); err != nil {
				return err
			}
		}
		if err := k8s.Get(t.Context(), client.ObjectKeyFromObject(rule), rule); err != nil {
			return err
		}
		for _, condition := range []string{policyv1alpha1.ConditionEnforced, policyv1alpha1.ConditionAudited} {
			if !meta.IsStatusConditionTrue(rule.Status.Conditions, condition) {
				return fmt.Errorf("the rule isn't %s: %+v", condition, rule.Status.Conditions)
			}
		}
		return nil
	})
	webhooks := &admissionregistrationv1.ValidatingWebhookConfiguration{}
	err = k8s.Get(t.Context(), client.ObjectKey{Name: configuration}, webhooks)
	if err != nil || len(webhooks.Webhooks) != 1 {
		t.Errorf("webhooks = %+v, %v", webhooks.Webhooks, err)
	}
	var leases coordinationv1.LeaseList
	if err := k8s.List(t.Context(), &leases, client.InNamespace(namespace)); err != nil || len(leases.Items) != 1 {
		t.Errorf("%d leases, %v", len(leases.Items), err)
	}
	for _, r := range replicas {
		if output := r.stop(); strings.Contains(output, "forbidden") {
			t.Errorf("a permission is missing:\n%s", output)
		}
	}
}

// accountKubeconfig returns a file with the access that Pods of the ServiceAccount have.
func accountKubeconfig(t *testing.T, namespace, name string) string {
	t.Helper()
	account := &corev1.ServiceAccount{Name: name, Namespace: namespace}
	token := &authenticationv1.TokenRequest{}
	if err := k8s.SubResource("token").Create(t.Context(), account, token); err != nil {
		t.Fatal(err)
	}
	config, err := clientcmd.LoadFromFile(kubeconfig)
	if err != nil {
		t.Fatal(err)
	}
	for user := range config.AuthInfos {
		config.AuthInfos[user] = &clientcmdapi.AuthInfo{Token: token.Status.Token}
	}
	file := filepath.Join(t.TempDir(), "kubeconfig")
	if err := clientcmd.WriteToFile(*config, file); err != nil {
		t.Fatal(err)
	}
	return file
}

// serviceLinks returns the variables that Kubernetes sets for the Services, as in
// pkg/kubelet/envvars of Kubernetes.
func serviceLinks(t *testing.T, objects map[string]*object, namespace string) []string {
	t.Helper()
	upper := func(name string) string { return strings.ToUpper(strings.ReplaceAll(name, "-", "_")) }
	var variables []string
	for _, o := range objects {
		if o.GetKind() != "Service" {
			continue
		}
		service := &corev1.Service{}
		if err := k8s.Get(t.Context(), client.ObjectKey{Namespace: namespace, Name: o.GetName()}, service); err != nil {
			t.Fatal(err)
		}
		name, host := upper(service.Name), service.Spec.ClusterIP
		for i, port := range service.Spec.Ports {
			number, protocol := fmt.Sprint(port.Port), strings.ToLower(string(port.Protocol))
			address := protocol + "://" + net.JoinHostPort(host, number)
			if i == 0 {
				variables = append(variables, name+"_SERVICE_HOST="+host, name+"_SERVICE_PORT="+number, name+"_PORT="+address)
			}
			if port.Name != "" {
				variables = append(variables, name+"_SERVICE_PORT_"+upper(port.Name)+"="+number)
			}
			prefix := name + "_PORT_" + number + "_" + strings.ToUpper(protocol)
			variables = append(variables,
				prefix+"="+address, prefix+"_PROTO="+protocol, prefix+"_PORT="+number, prefix+"_ADDR="+host)
		}
	}
	stopped := func(v string) bool { return strings.HasPrefix(v, "DOT_POLICY_WEBHOOK_PORT=tcp://") }
	if !slices.ContainsFunc(variables, stopped) {
		t.Errorf("the variable that stopped the manager is missing: %q", variables)
	}
	return variables
}

// TestFlagNames keeps out flags whose variables a Service in the namespace could set to
// a value that looks right. judgeflags recognizes the others.
func TestFlagNames(t *testing.T) {
	output, err := run(buildManager(t), "--help")
	if err != nil {
		t.Fatalf("%v\n%s", err, output)
	}
	flags := regexp.MustCompile(`(?m)^  -(\S+)`).FindAllStringSubmatch(output, -1)
	if len(flags) < 20 {
		t.Fatalf("flags = %q", flags)
	}
	link := regexp.MustCompile(`-service-(host|port|port-.+)$|-port-\d+-(tcp|udp|sctp)(-.+)?$`)
	for _, f := range flags {
		if link.MatchString(f[1]) {
			t.Errorf("Kubernetes could set the variable of -%s", f[1])
		}
	}
}

type replica struct {
	process *os.Process
	probes  string
	output  string // a file
	exited  chan struct{}
}

func startReplica(t *testing.T, manager string, arguments, variables []string) *replica {
	t.Helper()
	probes := freeAddress(t)
	_, port, _ := net.SplitHostPort(freeAddress(t))
	r := &replica{probes: "http://" + probes, output: filepath.Join(t.TempDir(), "output"), exited: make(chan struct{})}
	command := exec.Command(manager, append(slices.Clone(arguments),
		"--health-probe-bind-address="+probes, "--webhook-port="+port)...)
	// Nothing that configures the manager on this machine.
	command.Env = append(slices.DeleteFunc(os.Environ(), func(variable string) bool {
		return slices.ContainsFunc([]string{"DOT_POLICY_", "TYPESAFE_", "OPENAI_", "KUBE"}, func(prefix string) bool {
			return strings.HasPrefix(variable, prefix)
		})
	}), variables...)
	file, err := os.Create(r.output)
	if err != nil {
		t.Fatal(err)
	}
	command.Stdout, command.Stderr = file, file
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	go func() {
		_ = command.Wait() // it is killed, or ends too early
		_ = file.Close()
		close(r.exited)
	}()
	r.process = command.Process
	t.Cleanup(func() {
		output := r.stop()
		if t.Failed() {
			t.Logf("output of a replica:\n%s", output)
		}
	})
	return r
}

func (r *replica) ready() error {
	response, err := (&http.Client{Timeout: 2 * time.Second}).Get(r.probes + "/readyz")
	if err != nil {
		return err
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return errors.New(response.Status)
	}
	return nil
}

// stop returns the output. It can be called again.
func (r *replica) stop() string {
	_ = r.process.Kill()
	<-r.exited
	output, _ := os.ReadFile(r.output)
	return string(output)
}

func freeAddress(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	return listener.Addr().String()
}

func deleteCRD(t *testing.T, name string) {
	t.Helper()
	if output, err := run("kubectl", "delete", "crd", name, "--ignore-not-found", "--timeout=20s"); err != nil {
		t.Errorf("%v\n%s", err, output)
	}
}
