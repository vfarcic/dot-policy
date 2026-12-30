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

// Package chart tests the Helm chart with Helm itself, against the API server of
// envtest. No Pod runs there: test/chart/install.sh tests the rest in CI.
package chart

import (
	"context"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/yaml"

	policyv1alpha1 "github.com/vfarcic/dot-policy/api/v1alpha1"
)

const (
	chart         = "../../charts/dot-policy"
	chartFile     = "Chart.yaml"
	release       = "dot-policy"
	namespace     = "policies"
	configuration = "dot-policy-webhook"
	secretName    = "dot-policy-webhook-certificate"
	deployment    = "Deployment/dot-policy-controller-manager"
	customRole    = "dot-policy-audit-custom-resources"
	rulesCRD      = "rules.policy.devopstoolkit.ai"
	ruleText      = "Never."
	reportsCRD    = "policyreports.wgpolicyk8s.io"
)

var crds = []string{rulesCRD, "exemptions.policy.devopstoolkit.ai", reportsCRD, "cluster" + reportsCRD}

var (
	k8s        client.Client
	kubeconfig string
)

func TestMain(m *testing.M) { os.Exit(runTests(m)) }

// noticeChanges looks at the files that only Helm, Kustomize and the compiler read.
// Otherwise Go doesn't know that the tests depend on them, and shows old results. It
// only notices what happens in a test, not in TestMain.
var noticeChanges = sync.OnceValue(func() error {
	for _, dir := range []string{"charts", "config", "cmd", "internal"} {
		if err := filepath.WalkDir("../../"+dir, func(path string, _ fs.DirEntry, err error) error {
			if err == nil {
				_, err = os.Stat(path)
			}
			return err
		}); err != nil {
			return err
		}
	}
	return nil
})

func runTests(m *testing.M) (code int) {
	scheme := runtime.NewScheme()
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))
	utilruntime.Must(policyv1alpha1.AddToScheme(scheme))
	utilruntime.Must(apiextensionsv1.AddToScheme(scheme))
	// These accept everything. CI installs the real ones.
	env := &envtest.Environment{CRDs: []*apiextensionsv1.CustomResourceDefinition{
		anything("cert-manager.io", "v1", "Certificate"), anything("cert-manager.io", "v1", "Issuer"),
		anything("monitoring.coreos.com", "v1", "ServiceMonitor"),
	}}
	defer func() {
		if err := env.Stop(); err != nil {
			fmt.Fprintln(os.Stderr, "stopping envtest:", err)
			code = 1
		}
	}()
	config, err := env.Start()
	if err != nil {
		fmt.Fprintln(os.Stderr, "starting envtest (run through `make test`):", err)
		return 1
	}
	dir, err := os.MkdirTemp("", "chart")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer func() { _ = os.RemoveAll(dir) }()
	kubeconfig = filepath.Join(dir, "kubeconfig")
	if err := os.WriteFile(kubeconfig, env.KubeConfig, 0o600); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if k8s, err = client.New(config, client.Options{Scheme: scheme}); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if err := k8s.Create(context.Background(), &corev1.Namespace{Name: namespace}); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return m.Run()
}

// anything is the CRD of a kind whose objects can have any fields.
func anything(group, version, kind string) *apiextensionsv1.CustomResourceDefinition {
	singular := strings.ToLower(kind)
	return &apiextensionsv1.CustomResourceDefinition{
		Name: singular + "s." + group,
		Spec: apiextensionsv1.CustomResourceDefinitionSpec{
			Group: group, Scope: apiextensionsv1.NamespaceScoped,
			Names: apiextensionsv1.CustomResourceDefinitionNames{
				Kind: kind, ListKind: kind + "List", Plural: singular + "s", Singular: singular,
			},
			Versions: []apiextensionsv1.CustomResourceDefinitionVersion{{Name: version, Served: true, Storage: true,
				Schema: &apiextensionsv1.CustomResourceValidation{OpenAPIV3Schema: &apiextensionsv1.JSONSchemaProps{
					Type: "object", XPreserveUnknownFields: new(true),
				}}}},
		},
	}
}

func run(name string, arguments ...string) (string, error) {
	if err := noticeChanges(); err != nil {
		return "", err
	}
	command := exec.Command(name, arguments...)
	// Nothing from the user's Helm, and never the user's cluster.
	home := filepath.Dir(kubeconfig)
	command.Env = append(os.Environ(), "KUBECONFIG="+kubeconfig,
		"HELM_CONFIG_HOME="+home, "HELM_CACHE_HOME="+home, "HELM_DATA_HOME="+home)
	output, err := command.CombinedOutput()
	return string(output), err
}

func helm(t *testing.T, arguments ...string) string {
	t.Helper()
	// In front, so that arguments can override it.
	output, err := run("helm", append([]string{"--namespace=" + namespace}, arguments...)...)
	if err != nil {
		t.Fatalf("helm %s: %v\n%s", strings.Join(arguments, " "), err, output)
	}
	return output
}

type object = unstructured.Unstructured

// parse returns the objects in YAML by kind and name.
func parse(t *testing.T, documents string) map[string]*object {
	t.Helper()
	objects := map[string]*object{}
	for document := range strings.SplitSeq("\n"+documents, "\n---") {
		o := &object{}
		if err := yaml.Unmarshal([]byte(document), &o.Object); err != nil {
			t.Fatalf("%v in\n%s", err, document)
		}
		if len(o.Object) == 0 {
			continue
		}
		key := o.GetKind() + "/" + o.GetName()
		if objects[key] != nil {
			t.Errorf("there are two of %s", key)
		}
		objects[key] = o
	}
	return objects
}

func render(t *testing.T, arguments ...string) map[string]*object {
	t.Helper()
	return parse(t, helm(t, append([]string{"template", release, chart}, arguments...)...))
}

func container(t *testing.T, objects map[string]*object) map[string]any {
	t.Helper()
	containers, _, err := unstructured.NestedSlice(objects[deployment].Object, "spec", "template", "spec", "containers")
	if err != nil || len(containers) != 1 {
		t.Fatalf("containers = %v, %v", containers, err)
	}
	return containers[0].(map[string]any)
}

// TestMatchesConfig compares the chart, with its default values, with config/default.
// Whatever isn't listed here has to be the same in both.
func TestMatchesConfig(t *testing.T) {
	kustomize, err := filepath.Abs("../../bin/kustomize")
	if err != nil {
		t.Fatal(err)
	}
	output, err := run(kustomize, "build", "../../config/default")
	if err != nil {
		t.Fatalf("building config/default (run through `make test`): %v\n%s", err, output)
	}
	want, got := parse(t, output), parse(t, helm(t, "template", release, chart, "--namespace=dot-policy-system"))

	// Helm creates the namespace.
	delete(want, "Namespace/dot-policy-system")
	for _, additional := range []string{
		"PodDisruptionBudget/dot-policy-controller-manager",
		"ValidatingAdmissionPolicy/dot-policy-webhook-address", "ValidatingAdmissionPolicyBinding/dot-policy-webhook-address",
	} {
		if got[additional] == nil {
			t.Errorf("the chart has no %s", additional)
		}
		delete(got, additional)
	}
	for _, objects := range []map[string]*object{want, got} {
		for _, o := range objects {
			labels, annotations := o.GetLabels(), o.GetAnnotations()
			for _, name := range []string{
				"app.kubernetes.io/name", "app.kubernetes.io/managed-by", "app.kubernetes.io/version", "helm.sh/chart",
			} {
				delete(labels, name)
			}
			if o.GetKind() == "CustomResourceDefinition" {
				delete(annotations, "helm.sh/resource-policy")
				delete(annotations, "argocd.argoproj.io/sync-options")
			}
			unstructured.RemoveNestedField(o.Object, "metadata", "labels")
			unstructured.RemoveNestedField(o.Object, "metadata", "annotations")
			if len(labels) > 0 {
				o.SetLabels(labels)
			}
			if len(annotations) > 0 {
				o.SetAnnotations(annotations)
			}
		}
		// Kubernetes fills in the rules.
		unstructured.RemoveNestedField(objects["ClusterRole/"+customRole].Object, "rules")

		spec := objects[deployment].Object["spec"].(map[string]any)
		delete(spec, "replicas")
		pod := spec["template"].(map[string]any)["spec"].(map[string]any)
		delete(pod, "topologySpreadConstraints")
		delete(pod, "volumes")
		manager := pod["containers"].([]any)[0].(map[string]any)
		for _, field := range []string{"image", "imagePullPolicy", "volumeMounts"} {
			delete(manager, field)
		}
	}
	for _, key := range slices.Sorted(maps.Keys(want)) {
		if got[key] == nil {
			t.Errorf("the chart has no %s", key)
		} else if !reflect.DeepEqual(want[key].Object, got[key].Object) {
			t.Errorf("%s differs.\nconfig/default:\n%s\nchart:\n%s", key, text(want[key]), text(got[key]))
		}
	}
	for key := range got {
		if want[key] == nil {
			t.Errorf("config/default has no %s", key)
		}
	}
}

func text(o *object) string {
	data, _ := yaml.Marshal(o.Object)
	return string(data)
}

// TestValues checks what the chart renders with every set of values: that the API
// server knows every field, and that the manager knows every flag.
func TestValues(t *testing.T) {
	files, err := filepath.Glob(chart + "/ci/*.yaml")
	if err != nil || len(files) < 3 {
		t.Fatalf("files = %v, %v", files, err)
	}
	manager := buildManager(t)
	for _, file := range append(files, "../../charts/dot-policy/values.yaml") {
		t.Run(filepath.Base(file), func(t *testing.T) {
			objects := render(t, "--values="+file)
			for key, o := range objects {
				err := k8s.Create(t.Context(), o.DeepCopy(), client.DryRunAll, client.FieldValidation(metav1.FieldValidationStrict))
				if err != nil && !apierrors.IsAlreadyExists(err) {
					t.Errorf("%s: %v", key, err)
				}
				if instance := o.GetLabels()["app.kubernetes.io/instance"]; instance != "" {
					t.Errorf("%s has the label by which the manager recognizes Argo CD", key)
				}
			}
			arguments, _, err := unstructured.NestedStringSlice(container(t, objects), "args")
			if err != nil {
				t.Fatal(err)
			}
			// It reads all flags before it shows the help.
			if output, err := run(manager, append(arguments, "--help")...); err != nil {
				t.Errorf("the manager doesn't accept %q: %v\n%s", arguments, err, strings.SplitN(output, "\n", 2)[0])
			}
		})
	}
}

func TestMistakes(t *testing.T) {
	for _, mistake := range []string{
		"judges.apiKey=x", "TYPESAFE_API_KEY=x", "replicas=0", "audit.maxJudgment=5", "audit.interval=1",
		"image.digest=sha256:1",
		"audit.customResources[0].apiGroups[0]=*", "audit.customResources[0].apiGroups[0]=", "spreadOverNodes=Always",
		"resources.limits.memory=512M", "excludedNamespaces[0]=Not_One", "judges.llm.url=example.com",
	} {
		output, err := run("helm", "template", release, chart, "--set="+mistake)
		if err == nil || !strings.Contains(output, "schema") {
			t.Errorf("%s: %v\n%s", mistake, err, output[:min(len(output), 500)])
		}
	}
	if output, err := run("helm", "template", release, chart, "--kube-version=1.29.0"); err == nil {
		t.Errorf("Kubernetes 1.29 is accepted:\n%s", output[:min(len(output), 500)])
	}
}

func TestImage(t *testing.T) {
	digest, other := "sha256:"+strings.Repeat("a", 64), "sha256:"+strings.Repeat("b", 64)
	published := copyChart(t, func(file, content string) string {
		if file == chartFile {
			return strings.NewReplacer("appVersion: 0.1.0", "appVersion: 1.2.3",
				"annotations: {}", "annotations: {policy.devopstoolkit.ai/image-digest: "+digest+"}").Replace(content)
		}
		return content
	})
	const repository = "ghcr.io/vfarcic/dot-policy:"
	for want, values := range map[string]string{
		repository + "1.2.3@" + digest:         "replicas=2",
		"mirror.example.com/x:1.2.3@" + digest: "image.repository=mirror.example.com/x",
		repository + "1.2.4":                   "image.tag=1.2.4",
		repository + "1.2.4@" + other:          "image.tag=1.2.4,image.digest=" + other,
	} {
		objects := parse(t, helm(t, "template", release, published, "--set="+values))
		if got := container(t, objects)["image"]; got != want {
			t.Errorf("%s: image = %s, want %s", values, got, want)
		}
	}
}

// copyChart returns the folder of a changed copy.
func copyChart(t *testing.T, change func(file, content string) string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS(chart)); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{chartFile, "files/crds.yaml"} {
		content, err := os.ReadFile(filepath.Join(dir, file))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, file), []byte(change(file, string(content))), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func get(t *testing.T, name string, o client.Object) {
	t.Helper()
	if err := k8s.Get(t.Context(), client.ObjectKey{Namespace: namespace, Name: name}, o); err != nil {
		t.Fatal(err)
	}
}

func isGone(t *testing.T, name string, o client.Object) bool {
	t.Helper()
	err := k8s.Get(t.Context(), client.ObjectKey{Namespace: namespace, Name: name}, o)
	if client.IgnoreNotFound(err) != nil {
		t.Fatal(err)
	}
	return err != nil
}

// TestLifecycle installs, upgrades and uninstalls the chart, and does in between what
// the manager and Kubernetes would do. Server-side apply is the default of Helm 4;
// without it, Helm merges as Helm 3 does. The second round also installs the chart when
// the CRDs are still there.
func TestLifecycle(t *testing.T) {
	const outdated = "An outdated description"
	old := copyChart(t, func(file, content string) string {
		if file == chartFile {
			return strings.Replace(content, "\nversion: 0.1.0", "\nversion: 0.0.1", 1)
		}
		changed := strings.Replace(content, "description: Rule ", "description: "+outdated+" ", 1)
		if changed == content {
			t.Fatal("the CRD of Rule has another description")
		}
		return changed
	})
	rule := &policyv1alpha1.Rule{Name: "r", Spec: policyv1alpha1.RuleSpec{
		Rule: ruleText, Match: policyv1alpha1.RuleMatch{APIGroups: []string{""}, Resources: []string{"configmaps"}},
	}}
	description := func() string {
		crd := &apiextensionsv1.CustomResourceDefinition{}
		get(t, rulesCRD, crd)
		return crd.Spec.Versions[0].Schema.OpenAPIV3Schema.Description
	}
	for _, serverSide := range []string{"true", "false"} {
		t.Run("server-side="+serverSide, func(t *testing.T) {
			helm(t, "install", release, old, "--server-side="+serverSide, "--set=policyReports.installCRDs=true")
			if d := description(); !strings.Contains(d, outdated) {
				t.Errorf("description = %q", d)
			}
			if rule.UID == "" {
				eventually(t, "the CRD", func() error { return k8s.Create(t.Context(), rule) })
			}

			secret := &corev1.Secret{}
			get(t, secretName, secret)
			if len(secret.Data) != 0 {
				t.Errorf("the Secret isn't empty: %d entries", len(secret.Data))
			}
			data := map[string][]byte{
				"tls.crt": []byte("c"), "tls.key": []byte("k"), "audit-key": []byte("a"), "audit-judgments": []byte("{}"),
			}
			secret.Data = maps.Clone(data)
			webhooks := &admissionregistrationv1.ValidatingWebhookConfiguration{}
			get(t, configuration, webhooks)
			webhooks.Webhooks = []admissionregistrationv1.ValidatingWebhook{entry()}
			webhooks.OwnerReferences = []metav1.OwnerReference{{APIVersion: "v1", Kind: "Namespace", Name: namespace, UID: "u"}}
			role := &rbacv1.ClusterRole{}
			get(t, customRole, role)
			role.Rules = []rbacv1.PolicyRule{{
				APIGroups: []string{"example.com"}, Resources: []string{"widgets"}, Verbs: []string{"list"},
			}}
			for _, o := range []client.Object{secret, webhooks, role} {
				if err := k8s.Update(t.Context(), o, client.FieldOwner("manager")); err != nil {
					t.Fatal(err)
				}
			}

			helm(t, "upgrade", release, chart, "--server-side="+serverSide, "--values="+chart+"/ci/all-values.yaml")
			if d := description(); strings.Contains(d, outdated) {
				t.Error("the upgrade didn't update the CRD")
			}
			get(t, secretName, secret)
			get(t, configuration, webhooks)
			get(t, customRole, role)
			if !reflect.DeepEqual(secret.Data, data) || len(webhooks.Webhooks) != 1 ||
				len(webhooks.OwnerReferences) != 1 || len(role.Rules) != 1 {
				t.Errorf("the upgrade removed something: %d entries in the Secret, webhooks %+v, owners %+v, rules %+v",
					len(secret.Data), webhooks.Webhooks, webhooks.OwnerReferences, role.Rules)
			}
			testAddress(t, webhooks)

			helm(t, "uninstall", release)
			if !isGone(t, configuration, webhooks) || !isGone(t, secretName, secret) {
				t.Error("uninstalling left the webhook configuration or the Secret behind")
			}
			for _, crd := range crds {
				get(t, crd, &apiextensionsv1.CustomResourceDefinition{})
			}
			kept := &policyv1alpha1.Rule{}
			if get(t, rule.Name, kept); kept.UID != rule.UID {
				t.Error("the rule was deleted")
			}
		})
	}
	if err := k8s.Delete(t.Context(), rule); err != nil {
		t.Error(err)
	}
}

func entry() admissionregistrationv1.ValidatingWebhook {
	return admissionregistrationv1.ValidatingWebhook{
		Name: "rules.policy.devopstoolkit.ai", SideEffects: new(admissionregistrationv1.SideEffectClassNone),
		AdmissionReviewVersions: []string{"v1"}, FailurePolicy: new(admissionregistrationv1.Ignore),
		ClientConfig: admissionregistrationv1.WebhookClientConfig{Service: &admissionregistrationv1.ServiceReference{
			Namespace: namespace, Name: configuration,
		}},
	}
}

// testAddress tries to send requests elsewhere, and everything that has to work.
func testAddress(t *testing.T, webhooks *admissionregistrationv1.ValidatingWebhookConfiguration) {
	t.Helper()
	update := func(change func(*admissionregistrationv1.WebhookClientConfig)) error {
		changed := webhooks.DeepCopy()
		second := entry()
		second.Name = "second.policy.devopstoolkit.ai"
		change(&second.ClientConfig)
		changed.Webhooks = append(changed.Webhooks, second)
		return k8s.Update(t.Context(), changed, client.DryRunAll)
	}
	for name, change := range map[string]func(*admissionregistrationv1.WebhookClientConfig){
		"a URL": func(c *admissionregistrationv1.WebhookClientConfig) {
			c.Service, c.URL = nil, new("https://example.com")
		},
		"another Service":   func(c *admissionregistrationv1.WebhookClientConfig) { c.Service.Name = "x" },
		"another namespace": func(c *admissionregistrationv1.WebhookClientConfig) { c.Service.Namespace = "default" },
	} {
		// The API server takes a moment to notice the policy.
		eventually(t, name+" to be refused", func() error {
			if err := update(change); err == nil || !strings.Contains(err.Error(), "own Service") {
				return fmt.Errorf("the update was answered with: %v", err)
			}
			return nil
		})
	}
	if err := update(func(*admissionregistrationv1.WebhookClientConfig) {}); err != nil {
		t.Errorf("what the manager does: %v", err)
	}
	empty := webhooks.DeepCopy()
	empty.Webhooks = nil
	if err := k8s.Update(t.Context(), empty, client.DryRunAll); err != nil {
		t.Errorf("removing all webhooks: %v", err)
	}
	if err := k8s.Delete(t.Context(), webhooks, client.DryRunAll); err != nil {
		t.Errorf("deleting the configuration: %v", err)
	}
}

func eventually(t *testing.T, what string, try func() error) {
	t.Helper()
	deadline := time.Now().Add(40 * time.Second)
	for {
		err := try()
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("waiting for %s: %v", what, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// TestFromConfig moves from config/ to Helm as docs/installing.md says.
func TestFromConfig(t *testing.T) {
	const namespace = "dot-policy-system"
	deleteCRDs := func() {
		for _, name := range crds {
			deleteCRD(t, name)
		}
	}
	deleteCRDs() // from other tests
	t.Cleanup(deleteCRDs)
	built, err := run("../../bin/kustomize", "build", "../../config/default")
	if err != nil {
		t.Fatalf("building config/default (run through `make test`): %v\n%s", err, built)
	}
	file := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(file, []byte(built), 0o600); err != nil {
		t.Fatal(err)
	}
	if output, err := run("kubectl", "apply", "--filename", file); err != nil {
		t.Fatalf("%v\n%s", err, output)
	}
	// config/ leaves those of policy reports to the user.
	if output, err := run("kubectl", "apply", "--filename", chart+"/files/policy-report-crds.yaml"); err != nil {
		t.Fatalf("%v\n%s", err, output)
	}
	testStarts(t, parse(t, built), namespace)
	// What the manager writes.
	secret, webhooks := &corev1.Secret{}, &admissionregistrationv1.ValidatingWebhookConfiguration{}
	secretKey := client.ObjectKey{Namespace: namespace, Name: secretName}
	webhooksKey := client.ObjectKey{Name: configuration}
	read := func() {
		t.Helper()
		if err := k8s.Get(t.Context(), secretKey, secret); err != nil {
			t.Fatal(err)
		}
		if err := k8s.Get(t.Context(), webhooksKey, webhooks); err != nil {
			t.Fatal(err)
		}
	}
	read()
	secret.Data = map[string][]byte{"audit-key": []byte("a")}
	webhook := entry()
	webhook.ClientConfig.Service.Namespace = namespace
	webhooks.Webhooks = []admissionregistrationv1.ValidatingWebhook{webhook}
	for _, o := range []client.Object{secret, webhooks} {
		// The API server takes a moment to forget the policy of a chart that another test
		// uninstalled, which had another namespace.
		eventually(t, "the manager's update", func() error {
			return k8s.Update(t.Context(), o, client.FieldOwner("manager"))
		})
	}
	rule := &policyv1alpha1.Rule{Name: "from-config", Spec: policyv1alpha1.RuleSpec{
		Rule: ruleText, Match: policyv1alpha1.RuleMatch{APIGroups: []string{""}, Resources: []string{"configmaps"}},
	}}
	eventually(t, "the CRD", func() error { return k8s.Create(t.Context(), rule) })

	checkKept := func(after string) {
		t.Helper()
		read()
		if string(secret.Data["audit-key"]) != "a" || len(webhooks.Webhooks) != 1 {
			t.Errorf("%s removed something: %d entries in the Secret, webhooks %+v", after, len(secret.Data), webhooks.Webhooks)
		}
		kept := &policyv1alpha1.Rule{}
		if err := k8s.Get(t.Context(), client.ObjectKeyFromObject(rule), kept); err != nil || kept.UID != rule.UID {
			t.Errorf("%s: %v, or the rule is another one", after, err)
		}
	}
	helm(t, "install", release, chart, "--namespace="+namespace, "--take-ownership", "--force-conflicts")
	checkKept("installing")

	// kubectl still owns the fields that were the same in both.
	for _, change := range []string{"audit.rate=4", "audit.rate=4,resources.limits.memory=1Gi"} {
		output, err := run("helm", "upgrade", release, chart, "--namespace="+namespace, "--set="+change)
		if err == nil || !strings.Contains(output, "conflict") {
			t.Errorf("docs/installing.md asks for --force-conflicts, but without it %s gives %v\n%s", change, err, output)
		}
		helm(t, "upgrade", release, chart, "--namespace="+namespace, "--set="+change, "--force-conflicts")
	}
	manager := &appsv1.Deployment{}
	managerKey := client.ObjectKey{Namespace: namespace, Name: "dot-policy-controller-manager"}
	if err := k8s.Get(t.Context(), managerKey, manager); err != nil {
		t.Fatal(err)
	}
	c := manager.Spec.Template.Spec.Containers[0]
	if memory := c.Resources.Limits.Memory().String(); memory != "1Gi" || !slices.Contains(c.Args, "--audit-rate=4") {
		t.Errorf("after the upgrades: memory %s, arguments %v", memory, c.Args)
	}
	checkKept("upgrading")
	helm(t, "uninstall", release, "--namespace="+namespace)
}

// TestReportsOfOthers: the CRDs of policy reports may belong to Kyverno.
func TestReportsOfOthers(t *testing.T) {
	existing := &apiextensionsv1.CustomResourceDefinition{}
	if !isGone(t, reportsCRD, existing) { // from another test
		if err := k8s.Delete(t.Context(), existing); err != nil {
			t.Fatal(err)
		}
		eventually(t, "the CRD to be deleted", func() error {
			if !isGone(t, reportsCRD, existing) {
				return fmt.Errorf("%s still exists", reportsCRD)
			}
			return nil
		})
	}
	foreign := anything("wgpolicyk8s.io", "v1alpha2", "PolicyReport")
	foreign.Annotations = map[string]string{
		"meta.helm.sh/release-name": "kyverno", "meta.helm.sh/release-namespace": "kyverno",
		"api-approved.kubernetes.io": "unapproved, for a test",
	}
	if err := k8s.Create(t.Context(), foreign); err != nil {
		t.Fatal(err)
	}
	unchanged := func(when string) {
		t.Helper()
		now := &apiextensionsv1.CustomResourceDefinition{}
		get(t, reportsCRD, now)
		if now.UID != foreign.UID || !reflect.DeepEqual(now.Annotations, foreign.Annotations) || len(now.Labels) != 0 ||
			!reflect.DeepEqual(now.Spec.Versions, foreign.Spec.Versions) {
			t.Errorf("%s changed the CRD", when)
		}
	}
	helm(t, "install", release, chart, "--set=policyReports.installCRDs=true", "--take-ownership")
	unchanged("installing")
	helm(t, "upgrade", release, chart, "--set=policyReports.installCRDs=true,replicas=1", "--take-ownership")
	unchanged("upgrading")
	helm(t, "uninstall", release)
	unchanged("uninstalling")
}

// TestWithoutLLM: the Pod gets no key that it doesn't need.
func TestWithoutLLM(t *testing.T) {
	for without, keys := range map[string][]any{
		"false": {"TYPESAFE_API_KEY", "OPENAI_API_KEY"}, "true": {"TYPESAFE_API_KEY"},
	} {
		c := container(t, render(t, "--set=judges.withoutLLM="+without))
		var names []any
		for _, variable := range c["env"].([]any) {
			if name := variable.(map[string]any)["name"]; strings.HasSuffix(name.(string), "_API_KEY") {
				names = append(names, name)
			}
		}
		arguments := c["args"].([]any)
		if !slices.Equal(names, keys) || !slices.Contains(arguments, any("--without-llm="+without)) {
			t.Errorf("withoutLLM=%s: keys %v, arguments %v", without, names, arguments)
		}
	}
}
