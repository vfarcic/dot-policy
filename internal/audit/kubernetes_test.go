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
	"strings"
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
	server.ControlPlane.GetAPIServer().Configure().Disable("disable-admission-plugins"). // envtest leaves out ServiceAccount
												Append("enable-admission-plugins", "AlwaysPullImages")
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
	const namespace, settings, usual = "default", "settings", "usual"
	create := func(object client.Object) {
		t.Helper()
		if err := c.Create(t.Context(), object); err != nil {
			t.Fatal(err)
		}
	}
	create(&corev1.ServiceAccount{Name: "default", Namespace: namespace, ImagePullSecrets: []corev1.LocalObjectReference{{Name: "registry"}}})
	create(&schedulingv1.PriorityClass{Name: usual, Value: 7, GlobalDefault: true})
	create(&corev1.LimitRange{Name: usual, Namespace: namespace, Spec: corev1.LimitRangeSpec{Limits: []corev1.LimitRangeItem{{
		Type:           corev1.LimitTypeContainer,
		Default:        corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("1Gi")},
		DefaultRequest: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("10m")},
	}}}})

	labels := map[string]string{appLabel: "a"}
	selector := &metav1.LabelSelector{MatchLabels: labels}
	limits := corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("1")}
	template := corev1.PodTemplateSpec{Labels: labels, Spec: corev1.PodSpec{
		InitContainers: []corev1.Container{{Name: "init", Image: "i"}},
		Containers: []corev1.Container{{
			Name: "c", Image: "i:1", Resources: corev1.ResourceRequirements{Limits: limits},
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
		{replicaSetKind, "replicasets", &appsv1.ReplicaSet{ObjectMeta: meta("a"), Spec: appsv1.ReplicaSetSpec{Selector: selector, Template: template}}, func(*corev1.PodSpec) {}},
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
		template, _ := ownerSpec["template"].(map[string]any)
		templateSpec, _ := template["spec"].(map[string]any)
		want, err := match.NewPodTemplate(ownerResource, templateSpec)
		if err != nil {
			t.Fatal(err)
		}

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
		if len(pod.Spec.Volumes) < 2 || pod.Spec.PriorityClassName != usual || len(pod.Spec.ImagePullSecrets) != 1 ||
			pod.Spec.Containers[0].ImagePullPolicy != corev1.PullAlways || len(pod.Spec.Containers[0].Resources.Limits) != 2 {
			t.Fatalf("the admission plugins added nothing: %+v", pod.Spec)
		}
		if !want.Describes(ownerResource, pod.Name, podSpec) {
			t.Errorf("%s: the Pod differs from the template: %v", test.name, podSpec)
		}
	}
	compareTemplates(t, c, namespace, template, once)
}

// compareTemplates checks a ReplicaSet and Jobs, created as the controllers do it.
func compareTemplates(t *testing.T, c client.Client, namespace string, template, once corev1.PodTemplateSpec) {
	t.Helper()
	spec := func(object client.Object) map[string]any {
		t.Helper()
		if err := c.Create(t.Context(), object); err != nil {
			t.Fatal(err)
		}
		gvk, err := c.GroupVersionKindFor(object)
		if err != nil {
			t.Fatal(err)
		}
		stored := &unstructured.Unstructured{}
		stored.SetGroupVersionKind(gvk)
		if err := c.Get(t.Context(), client.ObjectKeyFromObject(object), stored); err != nil {
			t.Fatal(err)
		}
		content, _ := stored.Object["spec"].(map[string]any)
		return content
	}
	same := func(name string, fingerprint func(map[string]any) ([32]byte, error), owner, created map[string]any) {
		t.Helper()
		want, err := fingerprint(owner)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := fingerprint(created); err != nil || got != want {
			t.Errorf("%s differs from its owner (%v): %v, %v", name, err, created, owner)
		}
	}

	template.Annotations = map[string]string{"a": "b"}
	deployment := &appsv1.Deployment{Name: "d", Namespace: namespace, Spec: appsv1.DeploymentSpec{
		Selector: &metav1.LabelSelector{MatchLabels: template.Labels}, Template: template,
	}}
	owner := spec(deployment)
	withHash := *deployment.Spec.Template.DeepCopy()
	withHash.Labels[appsv1.DefaultDeploymentUniqueLabelKey] = "h"
	same("the ReplicaSet", match.ReplicaSetFingerprint, owner, spec(&appsv1.ReplicaSet{Name: "d-h", Namespace: namespace, Spec: appsv1.ReplicaSetSpec{
		Replicas: new(int32(3)), Selector: &metav1.LabelSelector{MatchLabels: withHash.Labels}, Template: withHash,
	}}))

	for name, job := range map[string]batchv1.JobSpec{
		"plain":    {},
		"parallel": {Parallelism: new(int32(3))},
		"indexed":  {Completions: new(int32(2)), CompletionMode: new(batchv1.IndexedCompletion), BackoffLimitPerIndex: new(int32(1))},
		"with a policy": {PodFailurePolicy: &batchv1.PodFailurePolicy{Rules: []batchv1.PodFailurePolicyRule{{
			Action: batchv1.PodFailurePolicyActionFailJob, OnExitCodes: &batchv1.PodFailurePolicyOnExitCodesRequirement{
				Operator: batchv1.PodFailurePolicyOnExitCodesOpIn, Values: []int32{42},
			},
		}}}},
		"suspended": {Suspend: new(true), TTLSecondsAfterFinished: new(int32(9))},
	} {
		job.Template = once
		objectName := strings.ReplaceAll(name, " ", "-")
		cronJob := &batchv1.CronJob{Name: objectName, Namespace: namespace, Spec: batchv1.CronJobSpec{
			Schedule: "0 0 1 1 *", JobTemplate: batchv1.JobTemplateSpec{Spec: job},
		}}
		content := spec(cronJob)
		jobTemplate, _ := content["jobTemplate"].(map[string]any)
		owner, _ := jobTemplate["spec"].(map[string]any)
		same("the Job "+name, match.JobFingerprint, owner,
			spec(&batchv1.Job{Name: objectName, Namespace: namespace, Spec: *cronJob.Spec.JobTemplate.Spec.DeepCopy()}))
	}
}
