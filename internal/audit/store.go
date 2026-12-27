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
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"slices"

	authorizationv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// namespaceReports are the reports of one namespace. The key "" stands for
// cluster-scoped objects.
type namespaceReports struct {
	// Guarded by run.mu.
	contents
	dirty   bool // contents differ from what was saved
	unsaved int  // bytes, about
	unsent  int  // results of this audit about objects that can't be sent to the judges
	exempt  int  // results of this audit about exempted objects

	// Only used by the goroutine that runs the audit.
	saved      map[string]savedReport // by name
	count      int                    // of reports, a power of two
	largest    int                    // bytes when they were last looked at, or -1
	unwritable error
}

type savedReport struct {
	resourceVersion string
	checksum        [sha256.Size]byte
}

func newNamespaceReports(s seals, name string) *namespaceReports {
	return &namespaceReports{contents: newContents(s, name), saved: map[string]savedReport{}, count: 1, largest: -1}
}

// loadReports reads what earlier audits found out. Users can write reports too, so only
// those are read that audit could have written.
func loadReports(ctx context.Context, l lister, s seals) (map[string]*namespaceReports, error) {
	namespaces := map[string]*namespaceReports{}
	for _, resource := range []string{namespacedReports, clusterReports} {
		err := l.each(ctx, path(reportVersion, resource, ""), parameters{"labelSelector": managedByLabel + "=" + reportSource},
			func(raw json.RawMessage) error {
				var head struct{ Metadata reportMetadata }
				if err := json.Unmarshal(raw, &head); err != nil {
					return errors.New("a policy report can't be read")
				}
				index, ok := indexOf(head.Metadata.Name)
				if !ok {
					return nil
				}
				namespace := head.Metadata.Namespace
				n := namespaces[namespace]
				if n == nil {
					n = newNamespaceReports(s, namespace)
					namespaces[namespace] = n
				}
				for n.count <= index {
					n.count *= 2
				}
				saved := savedReport{resourceVersion: head.Metadata.ResourceVersion}
				// Otherwise it is overwritten, and what it was about is judged again.
				if report := (&policyReport{}); len(raw) <= maxReportBytes && json.Unmarshal(raw, report) == nil {
					if sum, err := report.checksum(); err == nil {
						saved.checksum = sum
						n.read(report)
					}
				}
				n.saved[head.Metadata.Name] = saved
				return nil
			})
		if err != nil {
			return nil, err
		}
	}
	return namespaces, nil
}

// render returns the reports the namespace should have. The last time in an audit, it
// also makes them fewer if they are nearly empty. The caller holds run.mu.
func (n *namespaceReports) render(last bool) (reports []*policyReport, err error) {
	for {
		if reports, n.largest, err = n.reports(n.count, last); err != nil {
			return nil, err
		}
		if n.largest <= fullBytes || n.count >= maxReports {
			break
		}
		n.count *= 2
	}
	if !last {
		return reports, nil
	}
	if n.empty() {
		n.count = 1
		return nil, nil
	}
	for n.count > 1 {
		fewer, largest, err := n.reports(n.count/2, last)
		if err != nil || largest > growBytes/2 {
			return reports, err
		}
		reports, n.largest, n.count = fewer, largest, n.count/2
	}
	return reports, nil
}

// save writes the reports that differ from the saved ones and deletes those that
// aren't needed any more.
func (n *namespaceReports) save(ctx context.Context, c client.Client, want []*policyReport) error {
	// New ones first: if they can't be created, nothing has been taken out of the others.
	isNew := func(r *policyReport) bool { _, ok := n.saved[r.Metadata.Name]; return !ok }
	slices.SortStableFunc(want, func(a, b *policyReport) int {
		switch {
		case isNew(a) == isNew(b):
			return 0
		case isNew(a):
			return -1
		}
		return 1
	})
	needed := map[string]bool{}
	for _, report := range want {
		needed[report.Metadata.Name] = true
		sum, err := report.checksum()
		if err != nil {
			return err
		}
		saved, ok := n.saved[report.Metadata.Name]
		if ok && saved.checksum == sum {
			continue
		}
		version, err := write(ctx, c, report, saved.resourceVersion)
		if err != nil {
			return err
		}
		n.saved[report.Metadata.Name] = savedReport{version, sum}
	}
	for name := range n.saved {
		if needed[name] {
			continue
		}
		old := &unstructured.Unstructured{}
		old.SetGroupVersionKind(reportVersion.WithKind(reportKind(n.namespace)))
		old.SetNamespace(n.namespace)
		old.SetName(name)
		if err := client.IgnoreNotFound(c.Delete(ctx, old)); err != nil {
			return err
		}
		delete(n.saved, name)
	}
	return nil
}

// write creates the report, or updates it if it has a resourceVersion. Someone may
// have changed or deleted it since it was read.
func write(ctx context.Context, c client.Client, report *policyReport, resourceVersion string) (string, error) {
	content, err := runtime.DefaultUnstructuredConverter.ToUnstructured(report)
	if err != nil {
		return "", err
	}
	object := &unstructured.Unstructured{Object: content}
	if resourceVersion != "" {
		object.SetResourceVersion(resourceVersion)
		if err = c.Update(ctx, object); err == nil {
			return object.GetResourceVersion(), nil
		}
		if !apierrors.IsNotFound(err) && !apierrors.IsConflict(err) {
			return "", err
		}
	}
	object = &unstructured.Unstructured{Object: content}
	object.SetResourceVersion("")
	if err = c.Create(ctx, object); err == nil {
		return object.GetResourceVersion(), nil
	}
	if !apierrors.IsAlreadyExists(err) {
		return "", err
	}
	current := &unstructured.Unstructured{}
	current.SetGroupVersionKind(object.GroupVersionKind())
	if err := c.Get(ctx, client.ObjectKeyFromObject(object), current); err != nil {
		return "", err
	}
	if current.GetLabels()[managedByLabel] != reportSource {
		return "", errors.New("a report of this name exists that dot-policy didn't create: " + object.GetName())
	}
	object = &unstructured.Unstructured{Object: content}
	object.SetResourceVersion(current.GetResourceVersion())
	err = c.Update(ctx, object)
	return object.GetResourceVersion(), err
}

// namespaceIsGone reports whether err says that the namespace is being deleted or
// doesn't exist any more.
func namespaceIsGone(err error) bool {
	return apierrors.HasStatusCause(err, corev1.NamespaceTerminatingCause) || apierrors.IsNotFound(err)
}

// mayWriteReports reports whether audit has the permission to write reports in every
// namespace. If not, there is no point in trying the next one.
func mayWriteReports(ctx context.Context, c client.Client, namespace string) (bool, error) {
	resource := namespacedReports
	if namespace == "" {
		resource = clusterReports
	}
	for _, verb := range []string{"create", "update"} {
		review := &authorizationv1.SelfSubjectAccessReview{Spec: authorizationv1.SelfSubjectAccessReviewSpec{
			ResourceAttributes: &authorizationv1.ResourceAttributes{Verb: verb, Group: reportVersion.Group, Resource: resource},
		}}
		if err := c.Create(ctx, review); err != nil {
			return false, err
		}
		if !review.Status.Allowed {
			return false, nil
		}
	}
	return true, nil
}
