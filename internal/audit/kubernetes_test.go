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

package audit

import (
	"fmt"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	schedulingv1 "k8s.io/api/scheduling/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/intstr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	"github.com/vfarcic/dot-policy/internal/match"
)

// TestWhatKubernetesAdds compares Pods with the templates they come from after an API
// server with all its usual admission plugins stored both. If a new version of Kubernetes
// adds something else, every Pod would be judged. What the controllers add is copied from
// their source code, because envtest has none.
func TestWhatKubernetesAdds(t *testing.T) {
	server := &envtest.Environment{}
	server.ControlPlane.GetAPIServer().Configure().Disable("disable-admission-plugins") // envtest leaves out ServiceAccount
	config, err := server.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := server.Stop(); err != nil {
			t.Error(err)
		}
	})
	c, err := client.New(config, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	const namespace, settings = "default", "settings"
	create := func(object client.Object) {
		t.Helper()
		if err := c.Create(t.Context(), object); err != nil {
			t.Fatal(err)
		}
	}
	create(&corev1.ServiceAccount{Name: "default", Namespace: namespace, ImagePullSecrets: []corev1.LocalObjectReference{{Name: "registry"}}})
	create(&schedulingv1.PriorityClass{Name: "usual", Value: 7, GlobalDefault: true})

	labels := map[string]string{appLabel: "a"}
	selector := &metav1.LabelSelector{MatchLabels: labels}
	limits := corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("1")}
	template := corev1.PodTemplateSpec{Labels: labels, Spec: corev1.PodSpec{
		InitContainers: []corev1.Container{{Name: "init", Image: "i"}},
		Containers: []corev1.Container{{
			Name: "c", Image: "i:latest", Resources: corev1.ResourceRequirements{Limits: limits},
			Ports:         []corev1.ContainerPort{{ContainerPort: 80}, {ContainerPort: 81, HostPort: 81}},
			LivenessProbe: &corev1.Probe{HTTPGet: &corev1.HTTPGetAction{Port: intstr.FromInt32(80)}},
			Env:           []corev1.EnvVar{{Name: "IP", ValueFrom: &corev1.EnvVarSource{FieldRef: &corev1.ObjectFieldSelector{FieldPath: "status.podIP"}}}},
			VolumeMounts:  []corev1.VolumeMount{{Name: settings, MountPath: "/settings"}},
		}},
		Volumes:     []corev1.Volume{{Name: settings, ConfigMap: &corev1.ConfigMapVolumeSource{Name: settings}}},
		HostNetwork: true,
		Tolerations: []corev1.Toleration{{Key: "mine", Operator: corev1.TolerationOpExists}},
	}}
	// The DaemonSet controller replaces it.
	required := &corev1.Affinity{NodeAffinity: &corev1.NodeAffinity{RequiredDuringSchedulingIgnoredDuringExecution: &corev1.NodeSelector{
		NodeSelectorTerms: []corev1.NodeSelectorTerm{{MatchExpressions: []corev1.NodeSelectorRequirement{{Key: "gpu", Operator: corev1.NodeSelectorOpExists}}}},
	}}}
	selective := *template.DeepCopy()
	selective.Spec.Affinity = required
	once := *template.DeepCopy()
	once.Spec.RestartPolicy = corev1.RestartPolicyNever

	onNode := func(spec *corev1.PodSpec) {
		spec.Affinity = &corev1.Affinity{NodeAffinity: &corev1.NodeAffinity{RequiredDuringSchedulingIgnoredDuringExecution: &corev1.NodeSelector{
			NodeSelectorTerms: []corev1.NodeSelectorTerm{{MatchFields: []corev1.NodeSelectorRequirement{
				{Key: metav1.ObjectNameField, Operator: corev1.NodeSelectorOpIn, Values: []string{"node-1"}},
			}}},
		}}}
		for key, effect := range map[string]corev1.TaintEffect{
			corev1.TaintNodeNotReady: corev1.TaintEffectNoExecute, corev1.TaintNodeUnreachable: corev1.TaintEffectNoExecute,
			corev1.TaintNodeDiskPressure: corev1.TaintEffectNoSchedule, corev1.TaintNodeMemoryPressure: corev1.TaintEffectNoSchedule,
			corev1.TaintNodePIDPressure: corev1.TaintEffectNoSchedule, corev1.TaintNodeUnschedulable: corev1.TaintEffectNoSchedule,
			corev1.TaintNodeNetworkUnavailable: corev1.TaintEffectNoSchedule,
		} {
			spec.Tolerations = append(spec.Tolerations, corev1.Toleration{Key: key, Operator: corev1.TolerationOpExists, Effect: effect})
		}
	}
	meta := func(name string) metav1.ObjectMeta { return metav1.ObjectMeta{Name: name, Namespace: namespace} }
	claims := []corev1.PersistentVolumeClaim{{Name: diskName, Spec: corev1.PersistentVolumeClaimSpec{
		AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce}, Resources: corev1.VolumeResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("1Gi")}},
	}}}
	for i, test := range []struct {
		name, resource string
		owner          client.Object
		change         func(*corev1.PodSpec) // what the controller adds
	}{
		{"ReplicaSet", "replicasets", &appsv1.ReplicaSet{ObjectMeta: meta("a"), Spec: appsv1.ReplicaSetSpec{Selector: selector, Template: template}}, func(*corev1.PodSpec) {}},
		{"DaemonSet", "daemonsets", &appsv1.DaemonSet{ObjectMeta: meta("a"), Spec: appsv1.DaemonSetSpec{Selector: selector, Template: template}}, onNode},
		{"DaemonSet with an affinity", "daemonsets", &appsv1.DaemonSet{ObjectMeta: meta("b"), Spec: appsv1.DaemonSetSpec{Selector: selector, Template: selective}}, onNode},
		{"StatefulSet", "statefulsets", &appsv1.StatefulSet{ObjectMeta: meta("a"), Spec: appsv1.StatefulSetSpec{
			Selector: selector, Template: template, ServiceName: "s", VolumeClaimTemplates: claims,
		}}, func(spec *corev1.PodSpec) {
			spec.Hostname, spec.Subdomain = "pod-3", "s"
			spec.Volumes = append([]corev1.Volume{{Name: diskName, PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "disk-pod-3"}}}, spec.Volumes...)
		}},
		{"Job", "jobs", &batchv1.Job{ObjectMeta: meta("a"), Spec: batchv1.JobSpec{
			Template: once, CompletionMode: new(batchv1.IndexedCompletion), Completions: new(int32(2)),
		}}, func(spec *corev1.PodSpec) {
			spec.Hostname = "a-0"
			for _, containers := range [][]corev1.Container{spec.InitContainers, spec.Containers} {
				for i := range containers {
					containers[i].Env = append(containers[i].Env, corev1.EnvVar{Name: "JOB_COMPLETION_INDEX", ValueFrom: &corev1.EnvVarSource{
						FieldRef: &corev1.ObjectFieldSelector{FieldPath: fmt.Sprintf("metadata.labels['%s']", batchv1.JobCompletionIndexAnnotation)},
					}})
				}
			}
		}},
	} {
		create(test.owner)
		stored := func(gvk schema.GroupVersionKind, key client.ObjectKey) *unstructured.Unstructured {
			t.Helper()
			object := &unstructured.Unstructured{}
			object.SetGroupVersionKind(gvk)
			if err := c.Get(t.Context(), key, object); err != nil {
				t.Fatal(err)
			}
			return object
		}
		gvk, err := c.GroupVersionKindFor(test.owner)
		if err != nil {
			t.Fatal(err)
		}
		owner := stored(gvk, client.ObjectKeyFromObject(test.owner))
		ownerResource := schema.GroupResource{Group: gvk.Group, Resource: test.resource}
		ownerSpec, _ := owner.Object["spec"].(map[string]any)
		want := podsOf(ownerResource, ownerSpec)

		// The controller creates it from the template it reads.
		var spec corev1.PodSpec
		switch o := test.owner.(type) {
		case *appsv1.ReplicaSet:
			spec = *o.Spec.Template.Spec.DeepCopy()
		case *appsv1.DaemonSet:
			spec = *o.Spec.Template.Spec.DeepCopy()
		case *appsv1.StatefulSet:
			spec = *o.Spec.Template.Spec.DeepCopy()
		case *batchv1.Job:
			spec = *o.Spec.Template.Spec.DeepCopy()
		}
		test.change(&spec)
		pod := &corev1.Pod{ObjectMeta: meta(fmt.Sprint("pod-", i)), Spec: spec}
		create(pod)
		object := stored(corev1.SchemeGroupVersion.WithKind("Pod"), client.ObjectKeyFromObject(pod))
		podSpec, _ := object.Object["spec"].(map[string]any)
		if len(pod.Spec.Volumes) < 2 || pod.Spec.PriorityClassName != "usual" || len(pod.Spec.ImagePullSecrets) != 1 {
			t.Fatalf("the admission plugins added nothing: %+v", pod.Spec)
		}
		got, err := match.PodFingerprint(ownerResource, pod.Name, podSpec)
		if err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("%s: the Pod differs from the template: %v", test.name, podSpec)
		}
	}
}
