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

package webhook

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	resourcev1 "k8s.io/api/resource/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/yaml"

	policyv1alpha1 "github.com/vfarcic/dot-policy/api/v1alpha1"
	"github.com/vfarcic/dot-policy/internal/match"
)

// TestDecisions has everything that needs only rules on a few kinds.
func TestDecisions(t *testing.T) {
	f := start(t, nil)
	audited := rule("audited", func(s *policyv1alpha1.RuleSpec) { s.Mode = policyv1alpha1.AuditMode }, "")
	f.enforce(rule("admits", on("configmaps", "serviceaccounts", "namespaces"), ""), audited)
	seen := &warnings{}
	user := as(t, userJane, seen)

	t.Run("allow", func(t *testing.T) {
		admitted(t, "create", user.Create(t.Context(), f.configMap("good", "fine")))
		if calls := f.judges.asked(); calls != 2 {
			t.Errorf("%d judgments, want one for each mode", calls)
		}
		if got := seen.take(); got != "" {
			t.Errorf("warnings = %q", got)
		}
	})
	t.Run("only audited", func(t *testing.T) {
		service := &corev1.Service{Name: "s", Namespace: f.namespace, Labels: map[string]string{"a": bad},
			Spec: corev1.ServiceSpec{Ports: []corev1.ServicePort{{Port: 1}}}}
		admitted(t, "create", user.Create(t.Context(), service))
		if got := seen.take(); got != `dot-policy: violates rule "audited" (not enforced). A model explains: It is in the EU.` {
			t.Errorf("warnings = %q", got)
		}
		if calls := f.judges.asked(); calls != 1 {
			t.Errorf("%d judgments", calls)
		}
	})
	t.Run("deny", func(t *testing.T) {
		err := user.Create(t.Context(), f.configMap("bad", bad))
		denied(t, "create", err, `violates 1 rule.`, `Rule "admits": Text of admits.`,
			"Explanation, written by a model: It is in the EU.", "ask for an Exemption (policy.devopstoolkit.ai)",
			fmt.Sprintf("%q for configmaps %q", f.namespace, "bad"))
		if strings.Contains(err.Error(), "audited") {
			t.Errorf("a rule in Audit mode is mentioned: %v", err)
		}
		if got := seen.take(); !strings.Contains(got, `violates rule "audited"`) {
			t.Errorf("warnings = %q", got)
		}
	})
	t.Run("overturned", func(t *testing.T) {
		admitted(t, "create", user.Create(t.Context(), f.configMap("overturned", overturned)))
	})
	t.Run("redacted fields", func(t *testing.T) {
		cm := f.configMap("redacted", bad)
		cm.Data["password"] = "hunter2-hunter2"
		err := user.Create(t.Context(), cm)
		denied(t, "create", err, "look like secrets", "data.password")
		if strings.Contains(err.Error(), "hunter2") {
			t.Errorf("the message has the secret: %v", err)
		}
	})
	t.Run("cluster-scoped", func(t *testing.T) {
		err := user.Create(t.Context(), &corev1.Namespace{Name: "bad", Labels: map[string]string{"x": bad}})
		denied(t, "create", err, "ask those who maintain it")
	})
	t.Run("generated name", func(t *testing.T) {
		cm := f.configMap("", bad)
		cm.GenerateName = "x-"
		denied(t, "create", user.Create(t.Context(), cm), "Exemption")
	})
	t.Run("not covered", func(t *testing.T) {
		f.judges.asked()
		admitted(t, "Secret", user.Create(t.Context(), &corev1.Secret{Name: "s", Namespace: f.namespace, StringData: map[string]string{"a": bad}}))
		admitted(t, "own namespace", user.Create(t.Context(), &corev1.ConfigMap{Name: "s", Namespace: ownNamespace, Data: map[string]string{"a": bad}}))
		admitted(t, kubeSystem, user.Create(t.Context(), &corev1.ConfigMap{Name: "s", Namespace: kubeSystem, Data: map[string]string{"a": bad}}))
		if calls := f.judges.asked(); calls != 0 {
			t.Errorf("%d judgments", calls)
		}
	})
	t.Run("what can't be judged is admitted with a warning", func(t *testing.T) {
		seen.take()
		for reason, value := range map[string]string{
			unanswered: unanswered, noReview: noReview, refused: refused, cutOff: cutOff, "big": strings.Repeat("some words ", 20_000),
		} {
			admitted(t, reason, user.Create(t.Context(), f.configMap(reason, value)))
			got := seen.take()
			if !strings.Contains(got, `without being judged by rule "admits"`) || strings.Contains(got, "internal address") {
				t.Errorf("%s: warnings = %q", reason, got)
			}
		}
		eventually(t, "the request for an audit", func() error {
			var r policyv1alpha1.Rule
			if err := k8s.Get(t.Context(), client.ObjectKey{Name: "admits"}, &r); err != nil {
				return err
			}
			if r.Status.LastAdmittedUnjudged == nil {
				return fmt.Errorf("status = %+v", r.Status)
			}
			return nil
		})
	})
	t.Run("sent twice, and one is dropped", func(t *testing.T) {
		ctx, drop := context.WithCancel(t.Context())
		first := make(chan error, 1)
		go func() { first <- user.Create(ctx, f.configMap("twice", deliberate)) }()
		time.AfterFunc(400*time.Millisecond, drop)
		time.Sleep(200 * time.Millisecond)
		denied(t, "the second", user.Create(t.Context(), f.configMap("twice", deliberate)), `violates 1 rule`)
		if err := <-first; err == nil {
			t.Error("the first wasn't dropped")
		}
	})
	t.Run("dry run", func(t *testing.T) {
		denied(t, "bad", user.Create(t.Context(), f.configMap("dry", bad), client.DryRunAll), `Rule "admits"`)
		admitted(t, "good", user.Create(t.Context(), f.configMap("dry", "dry"), client.DryRunAll))
	})

	t.Run("updates", func(t *testing.T) {
		// Created before there were rules, as far as dot-policy can tell.
		cm := f.configMap("existing", bad)
		cm.Finalizers = []string{"example.com/x", "example.com/y"}
		admitted(t, "create", as(t, match.APIServer, nil).Create(t.Context(), cm))
		f.judges.asked()
		admitted(t, "nothing changed", user.Update(t.Context(), cm))
		cm.ManagedFields = nil
		admitted(t, "managed fields", user.Update(t.Context(), cm))
		if calls := f.judges.asked(); calls != 0 {
			t.Errorf("%d judgments", calls)
		}
		changed := cm.DeepCopy()
		changed.Labels = map[string]string{"a": "b"}
		denied(t, "label", user.Update(t.Context(), changed))
		changed = cm.DeepCopy()
		changed.Finalizers = nil
		denied(t, "finalizers, not deleted", user.Update(t.Context(), changed))

		admitted(t, "delete", user.Delete(t.Context(), cm))
		if err := k8s.Get(t.Context(), client.ObjectKeyFromObject(cm), cm); err != nil {
			t.Fatal(err)
		}
		changed = cm.DeepCopy()
		changed.Finalizers, changed.Data["more"] = nil, "x"
		denied(t, "finalizers and something else", user.Update(t.Context(), changed))
		cm.Finalizers = cm.Finalizers[1:]
		admitted(t, "one finalizer", user.Update(t.Context(), cm))
		cm.Finalizers = nil
		admitted(t, "the last finalizer", user.Update(t.Context(), cm))
	})

	t.Run("exemptions", func(t *testing.T) {
		exemption := func(name, namespace string, expires time.Duration, resource string) *policyv1alpha1.Exemption {
			e := &policyv1alpha1.Exemption{Name: name, Namespace: namespace, Spec: policyv1alpha1.ExemptionSpec{
				Rules: []string{"admits"}, Reason: "r", Resources: []policyv1alpha1.ExemptedResource{{Resource: configMapResource, Name: resource}},
			}}
			if expires != 0 {
				e.Spec.ExpiresAt = new(metav1.NewTime(time.Now().Add(expires)))
			}
			return e
		}
		f.create(exemption("elsewhere", "default", 0, "elsewhere"))
		f.create(exemption("expired", f.namespace, -time.Minute, "expired"))
		f.create(exemption("expiring", f.namespace, 5*time.Second, "expiring"))
		valid := exemption("valid", f.namespace, 0, "exempted")
		f.create(valid)
		try := func(name string) error {
			return user.Create(t.Context(), f.configMap(name, bad+" "+name), client.DryRunAll)
		}
		eventually(t, "the exemptions", func() error { return try("exempted") })
		admitted(t, "before it expires", try("expiring"))
		denied(t, "another name", try("exempted-2"))
		denied(t, "another namespace", try("elsewhere"))
		denied(t, "expired", try("expired"))
		eventually(t, "it to expire", func() error {
			if try("expiring") == nil {
				return fmt.Errorf("still valid")
			}
			return nil
		})
		valid.Spec.Resources[0].Name = "changed"
		if err := k8s.Update(t.Context(), valid); err != nil {
			t.Fatal(err)
		}
		eventually(t, "the change", func() error { return try("changed") })
		denied(t, "no longer named", try("exempted"))
		if err := k8s.Delete(t.Context(), valid); err != nil {
			t.Fatal(err)
		}
		eventually(t, "the deletion", func() error {
			if try("changed") == nil {
				return fmt.Errorf("still valid")
			}
			return nil
		})
		if !strings.Contains(logs.String(), `"reason":"Exempted"`) {
			t.Error("exemptions aren't logged")
		}
	})

	t.Run("Kubernetes", func(t *testing.T) {
		accounts := as(t, "system:serviceaccount:kube-system:service-account-controller", nil)
		account := func(name string) *corev1.ServiceAccount {
			return &corev1.ServiceAccount{Name: name, Namespace: f.namespace, Labels: map[string]string{"x": bad}}
		}
		admitted(t, "default ServiceAccount", accounts.Create(t.Context(), account("default"), client.DryRunAll))
		denied(t, "another one", accounts.Create(t.Context(), account("other"), client.DryRunAll))
		denied(t, "by a user", user.Create(t.Context(), account("default"), client.DryRunAll))
		denied(t, "by an operator in kube-system",
			as(t, "system:serviceaccount:kube-system:operator", nil).Create(t.Context(), account("default"), client.DryRunAll))
	})

	t.Run("logs", func(t *testing.T) {
		text := logs.String()
		if !strings.Contains(text, `"reason":"Violated"`) || !strings.Contains(text, `"rules":["admits"]`) {
			t.Error("denials aren't logged")
		}
		for _, secret := range []string{"hunter2", bad, "It is in the EU"} {
			if i := strings.Index(text, secret); i >= 0 {
				t.Errorf("the logs have %q: %s", secret, text[max(0, i-300):i])
			}
		}
	})
}

func podSpec(image string) corev1.PodSpec {
	return corev1.PodSpec{Containers: []corev1.Container{{Name: "c", Image: image}}}
}

// TestWorkloads checks who is judged for Pods, and requests to subresources.
func TestWorkloads(t *testing.T) {
	f := start(t, nil)
	replicaSet := &appsv1.ReplicaSet{Name: "rs", Namespace: f.namespace, Spec: appsv1.ReplicaSetSpec{
		Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"a": "b"}},
		Template: corev1.PodTemplateSpec{Labels: map[string]string{"a": "b"}, Spec: podSpec("x")},
	}}
	f.create(replicaSet)
	existing := &corev1.Pod{Name: "existing", Namespace: f.namespace, Spec: podSpec("x")}
	f.create(existing)
	f.enforce(rule("both", on("pods", "replicasets", "deployments", "configmaps", "namespaces", "persistentvolumeclaims", "statefulsets", "resourceclaims"),
		"", "apps", resourcev1.GroupName))
	user := as(t, userJane, nil)
	controller := as(t, "system:serviceaccount:kube-system:replicaset-controller", nil)
	pod := func(name string) *corev1.Pod {
		return &corev1.Pod{Name: name, Namespace: f.namespace, Spec: podSpec(bad),
			OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(replicaSet, appsv1.SchemeGroupVersion.WithKind("ReplicaSet"))}}
	}
	admitted(t, "Pod by the controller, owner covered", controller.Create(t.Context(), pod("p"), client.DryRunAll))
	denied(t, "Pod by a user with the same owner", user.Create(t.Context(), pod("p"), client.DryRunAll))
	orphan := pod("p")
	orphan.OwnerReferences = nil
	denied(t, "Pod by the controller without an owner", controller.Create(t.Context(), orphan, client.DryRunAll))
	admitted(t, "update by a controller", controller.Patch(t.Context(), existing.DeepCopy(),
		client.RawPatch("application/merge-patch+json", []byte(`{"metadata":{"labels":{"x":"`+bad+`"}}}`)), client.DryRunAll))

	// The StatefulSet controller copies what users write into claim templates.
	claims := as(t, "system:serviceaccount:kube-system:statefulset-controller", nil)
	claim := func(owner *metav1.OwnerReference) *corev1.PersistentVolumeClaim {
		return &corev1.PersistentVolumeClaim{Name: "disk-set-0", Namespace: f.namespace, Labels: map[string]string{"x": bad},
			OwnerReferences: []metav1.OwnerReference{*owner}, Spec: corev1.PersistentVolumeClaimSpec{
				AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
				Resources:   corev1.VolumeResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("1Gi")}},
			}}
	}
	set := &metav1.ObjectMeta{Name: "set", UID: "1"}
	admitted(t, "claim of a StatefulSet", claims.Create(t.Context(),
		claim(metav1.NewControllerRef(set, appsv1.SchemeGroupVersion.WithKind("StatefulSet"))), client.DryRunAll))
	denied(t, "claim that names a Pod as its owner", claims.Create(t.Context(),
		claim(metav1.NewControllerRef(existing, corev1.SchemeGroupVersion.WithKind("Pod"))), client.DryRunAll))

	// The rule covers its Pod, which only names the template.
	denied(t, "ResourceClaim of a Pod", as(t, "system:serviceaccount:kube-system:resource-claim-controller", nil).Create(t.Context(),
		&resourcev1.ResourceClaim{Name: "gpu", Namespace: f.namespace, Labels: map[string]string{"x": bad},
			OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(existing, corev1.SchemeGroupVersion.WithKind("Pod"))}}, client.DryRunAll))

	debug := existing.DeepCopy()
	debug.Spec.EphemeralContainers = []corev1.EphemeralContainer{{Name: "debug", Image: bad}}
	denied(t, "ephemeral container", user.SubResource("ephemeralcontainers").Update(t.Context(), debug))
	debug.Spec.EphemeralContainers[0].Image = "busybox"
	admitted(t, "harmless ephemeral container", user.SubResource("ephemeralcontainers").Update(t.Context(), debug))

	f.judges.asked()
	status := &corev1.Pod{}
	if err := k8s.Get(t.Context(), client.ObjectKeyFromObject(existing), status); err != nil {
		t.Fatal(err)
	}
	status.Status.Message = bad
	admitted(t, "only the status", user.Status().Update(t.Context(), status))
	if calls := f.judges.asked(); calls != 0 {
		t.Errorf("only the status: %d judgments", calls)
	}
	status.Annotations = map[string]string{"x": bad}
	denied(t, "status with an annotation", user.Status().Update(t.Context(), status))

	ns := &corev1.Namespace{}
	if err := k8s.Get(t.Context(), client.ObjectKey{Name: f.namespace}, ns); err != nil {
		t.Fatal(err)
	}
	finalize := func(annotation string) error {
		changed := ns.DeepCopy()
		changed.Annotations = map[string]string{"x": annotation}
		return user.SubResource("finalize").Update(t.Context(), changed)
	}
	denied(t, "finalize", finalize(bad))
	admitted(t, "finalize", finalize("fine"))

	f.create(rule("only-pods", on("pods"), ""))
	eventually(t, "the rule that covers only pods", func() error {
		if controller.Create(t.Context(), pod("p"), client.DryRunAll) == nil {
			return fmt.Errorf("not denied")
		}
		return nil
	})
	denied(t, "Pod by the controller, owner not covered", controller.Create(t.Context(), pod("p"), client.DryRunAll), `Rule "only-pods"`)
}

// TestBlocking checks rules that opted into blocking, first with judges that don't
// answer and then without dot-policy.
func TestBlocking(t *testing.T) {
	f := start(t, nil)
	block := rule("blocks", func(s *policyv1alpha1.RuleSpec) {
		blocking("configmaps", "pods", "clusterroles", "nodes", "deployments", "namespaces")(s)
		s.Match.Namespaces.Exclude = []string{"infra-*"}
	}, "", "apps", "rbac.authorization.k8s.io")
	infra := &corev1.Namespace{GenerateName: "infra-"}
	f.create(infra)
	existing := f.configMap("existing", "x")
	f.create(existing)
	f.enforce(block, rule("admits", on("services"), ""))
	seen := &warnings{}
	user := as(t, userJane, seen)

	denied(t, "violation", user.Create(t.Context(), f.configMap("x", bad)), `Rule "blocks"`)
	for value, advice := range map[string]string{
		unanswered: "Try again later", noReview: "Try again later", refused: "so change it", cutOff: "so change it",
		strings.Repeat("some words ", 20_000): "Make it smaller",
	} {
		err := user.Create(t.Context(), f.configMap("x", value))
		denied(t, value[:7], err, "couldn't judge it", `Rule "blocks"`, advice)
		if strings.Contains(err.Error(), "internal address") {
			t.Errorf("the message has details: %v", err)
		}
	}
	role := func(name, label string) *rbacv1.ClusterRole {
		return &rbacv1.ClusterRole{Name: name, Labels: map[string]string{"x": label}}
	}
	denied(t, "ClusterRole that violates", user.Create(t.Context(), role("x", bad), client.DryRunAll))
	admitted(t, "ClusterRole without an answer", user.Create(t.Context(), role("x", unanswered), client.DryRunAll))
	if got := seen.take(); strings.Count(got, "without being judged") != 1 {
		t.Errorf("warnings = %q, want one", got)
	}

	// Judges aren't asked twice, although both entries match.
	f.judges.asked()
	admitted(t, "good", user.Create(t.Context(), f.configMap("x", "fine"), client.DryRunAll))
	if calls := f.judges.asked(); calls != 1 {
		t.Errorf("%d judgments", calls)
	}

	f.replicas[0].stop()
	service := func(namespace string) *corev1.Service {
		return &corev1.Service{Name: "s", Namespace: namespace, Spec: corev1.ServiceSpec{Ports: []corev1.ServicePort{{Port: 1}}}}
	}
	if err := user.Create(t.Context(), f.configMap("down", "fine")); err == nil || !strings.Contains(err.Error(), blockingEntry) {
		t.Errorf("dot-policy is down, blocking rule: %v", err)
	}
	admitted(t, "a kind without a blocking rule", user.Create(t.Context(), service(f.namespace), client.DryRunAll))

	// What a cluster needs to come back, for example after a restart of all nodes.
	cm := func(namespace string) *corev1.ConfigMap { return &corev1.ConfigMap{Name: "y", Namespace: namespace} }
	deployment := func(namespace string) *appsv1.Deployment {
		return &appsv1.Deployment{Name: "d", Namespace: namespace, Spec: appsv1.DeploymentSpec{
			Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"a": "b"}},
			Template: corev1.PodTemplateSpec{Labels: map[string]string{"a": "b"}, Spec: podSpec("x")},
		}}
	}
	pod := &corev1.Pod{Name: "p", Namespace: f.namespace, Spec: podSpec("x")}
	node := &corev1.Node{Name: "n"}
	admitted(t, "Node", as(t, "admin", nil).Create(t.Context(), node))
	node.Status.Conditions = []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}
	node.Annotations = map[string]string{"a": "b"}
	admitted(t, "Node status", as(t, "admin", nil).Status().Update(t.Context(), node))
	admitted(t, "delete the Node", user.Delete(t.Context(), node))
	admitted(t, "Pod by a controller", as(t, "system:serviceaccount:kube-system:replicaset-controller", nil).Create(t.Context(), pod, client.DryRunAll))
	admitted(t, "own Deployment", user.Create(t.Context(), deployment(ownNamespace), client.DryRunAll))
	admitted(t, kubeSystem, user.Create(t.Context(), deployment(kubeSystem), client.DryRunAll))
	admitted(t, "excluded by the rule", user.Create(t.Context(), cm(infra.Name), client.DryRunAll))
	admitted(t, "ClusterRole", user.Create(t.Context(), role("y", "x"), client.DryRunAll))
	admitted(t, "deletion", user.Delete(t.Context(), existing))
	own := &apiextensionsv1.CustomResourceDefinition{}
	if err := k8s.Get(t.Context(), client.ObjectKey{Name: "rules.policy.devopstoolkit.ai"}, own); err != nil {
		t.Fatal(err)
	}
	own.Labels = map[string]string{"repaired": "yes"}
	admitted(t, "own CRD", user.Update(t.Context(), own))
	// The way out.
	if err := k8s.Get(t.Context(), client.ObjectKeyFromObject(block), block); err != nil { // the status has changed
		t.Fatal(err)
	}
	block.Spec.OnJudgeFailure = policyv1alpha1.AdmitOnJudgeFailure
	admitted(t, "changing the rule", user.Update(t.Context(), block))
	configuration := f.configuration()
	admitted(t, "deleting the configuration", user.Delete(t.Context(), configuration))
	eventually(t, "requests to be admitted again", func() error {
		return user.Create(t.Context(), f.configMap("down", "fine"), client.DryRunAll)
	})
	if owner := configuration.OwnerReferences; len(owner) != 1 || owner[0].Kind != "Namespace" || owner[0].Name != ownNamespace {
		t.Errorf("owner = %+v", owner)
	}
}

// TestDeadline: whoever sends a request chooses its timeout, and gets an answer before it is over.
func TestDeadline(t *testing.T) {
	f := start(t, nil)
	f.enforce(rule("admits", on("configmaps"), ""), rule("blocks", blocking("serviceaccounts"), ""))
	// The API server passes on what is left of the time its caller gives it.
	limited := rest.CopyConfig(config)
	limited.Timeout = 5 * time.Second
	seen := &warnings{}
	limited.WarningHandler = seen
	raw, err := client.New(limited, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	try := func(object client.Object) (time.Duration, error) {
		started := time.Now()
		err := raw.Create(t.Context(), object, client.DryRunAll)
		return time.Since(started), err
	}
	took, err := try(f.configMap("slow", slow))
	admitted(t, "slow judge", err)
	if got := seen.take(); !strings.Contains(got, "timeout is too short") || took < 2*time.Second || took > 4900*time.Millisecond {
		t.Errorf("after %s: %q", took, got)
	}
	took, err = try(&corev1.ServiceAccount{Name: "slow", Namespace: f.namespace, Labels: map[string]string{"x": slow}})
	denied(t, "slow judge, blocking rule", err, "Try again with a longer timeout")
	if !apierrors.IsTimeout(err) || took > 4900*time.Millisecond {
		t.Errorf("after %s: %v", took, err)
	}
}

func TestCustomResources(t *testing.T) {
	f := start(t, nil)
	f.enforce(rule("core", on("configmaps"), ""), rule("custom", nil, "*.com"))
	for _, entry := range f.configuration().Webhooks {
		for _, r := range entry.Rules {
			if slices.Contains(r.APIGroups, "*") || slices.Contains(r.APIGroups, "*.com") {
				t.Errorf("wildcard in %+v", r)
			}
		}
	}
	data, err := os.ReadFile("testdata/widgets.yaml")
	if err != nil {
		t.Fatal(err)
	}
	definition := &apiextensionsv1.CustomResourceDefinition{}
	if err := yaml.UnmarshalStrict(data, definition); err != nil {
		t.Fatal(err)
	}
	f.create(definition)
	widget := func(region string) *unstructured.Unstructured {
		return &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "example.com/v1", "kind": "Widget",
			"metadata": map[string]any{"name": "w", "namespace": f.namespace}, "spec": map[string]any{"region": region},
		}}
	}
	eventually(t, "the CRD to be covered", func() error {
		err := k8s.Create(t.Context(), widget(bad), client.DryRunAll)
		if err == nil || !strings.Contains(err.Error(), `Rule "custom"`) {
			return fmt.Errorf("not denied: %v", err)
		}
		return nil
	})
	w := widget("fine")
	admitted(t, "good", k8s.Create(t.Context(), w))
	f.judges.asked()
	w.Object["status"] = map[string]any{"phase": bad}
	admitted(t, "status", k8s.Status().Update(t.Context(), w))
	admitted(t, "nothing but the version changes", k8s.Update(t.Context(), w))
	if calls := f.judges.asked(); calls != 0 {
		t.Errorf("%d judgments", calls)
	}
}

func TestLimits(t *testing.T) {
	f := start(t, func(o *Options) { o.Users.Rate, o.Users.Burst = 0.001, 3 })
	f.enforce(rule("r", blocking("configmaps"), ""))
	jane, joe := as(t, userJane, nil), as(t, "joe", nil)
	create := func(c client.Client, name string) error {
		return c.Create(t.Context(), f.configMap(name, name), client.DryRunAll)
	}
	for i := range 3 {
		admitted(t, "within the limit", create(jane, fmt.Sprintf("jane-%d", i)))
	}
	denied(t, "above the limit", create(jane, "jane-3"), "Try again in a moment")
	admitted(t, "known already", create(jane, "jane-0"))
	admitted(t, "somebody else", create(joe, "joe-0"))
}

func TestNoJudges(t *testing.T) {
	f := start(t, func(o *Options) { o.Engine, o.NoEngine = nil, "TYPESAFE_API_KEY is not set" })
	f.create(rule("admits", on("serviceaccounts"), ""))
	f.enforce(rule("blocks", blocking("configmaps"), ""))
	seen := &warnings{}
	user := as(t, userJane, seen)
	denied(t, "blocking rule", user.Create(t.Context(), f.configMap("x", "fine")), "couldn't judge it")
	eventually(t, "the warning", func() error {
		admitted(t, "admitting rule", user.Create(t.Context(), &corev1.ServiceAccount{Name: "x", Namespace: f.namespace}, client.DryRunAll))
		if got := seen.take(); !strings.Contains(got, "without being judged") {
			return fmt.Errorf("warnings = %q", got)
		}
		return nil
	})
}

// TestKubernetesUsernames compares the list with the roles that the API server creates
// for the controllers of its version.
func TestKubernetesUsernames(t *testing.T) {
	var want []string
	eventually(t, "the roles", func() error {
		want = []string{"system:apiserver", "system:kube-controller-manager", "system:kube-scheduler"}
		var roles rbacv1.ClusterRoleList
		if err := k8s.List(t.Context(), &roles); err != nil {
			return err
		}
		for _, role := range roles.Items {
			if name, ok := strings.CutPrefix(role.Name, "system:controller:"); ok {
				want = append(want, "system:serviceaccount:kube-system:"+name)
			}
		}
		if len(want) < 30 {
			return fmt.Errorf("%d names", len(want))
		}
		return nil
	})
	got := match.KubernetesUsernames()
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("KubernetesUsernames() = %q, the API server has %q", got, want)
	}
}
