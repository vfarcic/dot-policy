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
	"errors"
	"fmt"
	"sync"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// namespaceReports are the reports of one namespace. The key "" stands for
// cluster-scoped objects.
type namespaceReports struct {
	name string

	// Guarded by run.mu.
	contents
	unwritable bool

	reserving sync.Mutex // held while the first report is created

	saving sync.Mutex
	saved  map[string]savedReport // by name, guarded by saving
}

type savedReport struct {
	resourceVersion string
	checksum        [sha256.Size]byte
}

func newNamespaceReports(name string) *namespaceReports {
	return &namespaceReports{name: name, contents: newContents(), saved: map[string]savedReport{}}
}

func (n *namespaceReports) exists() bool {
	n.saving.Lock()
	defer n.saving.Unlock()
	return len(n.saved) > 0
}

// loadReports reads what earlier audits found out.
func loadReports(ctx context.Context, reader client.Reader) (map[string]*namespaceReports, error) {
	namespaces := map[string]*namespaceReports{}
	for _, kind := range []string{namespacedReport, clusterReport} {
		list := &unstructured.UnstructuredList{}
		list.SetGroupVersionKind(reportVersion.WithKind(kind + "List"))
		err := eachPage(ctx, reader, list, reportPageSize, func() error {
			for i := range list.Items {
				report := &policyReport{}
				if err := runtime.DefaultUnstructuredConverter.FromUnstructured(list.Items[i].Object, report); err != nil {
					return fmt.Errorf("%s %s/%s: %w", kind, list.Items[i].GetNamespace(), list.Items[i].GetName(), err)
				}
				sum, err := report.checksum()
				if err != nil {
					return err
				}
				n := namespaces[report.Metadata.Namespace]
				if n == nil {
					n = newNamespaceReports(report.Metadata.Namespace)
					namespaces[report.Metadata.Namespace] = n
				}
				n.saved[report.Metadata.Name] = savedReport{report.Metadata.ResourceVersion, sum}
				n.read(report)
			}
			return nil
		}, client.MatchingLabels{managedByLabel: reportSource})
		if err != nil {
			return nil, err
		}
	}
	return namespaces, nil
}

// save writes the reports that differ from the saved ones and deletes those that
// aren't needed any more. want is nil or what contents.reports returned.
func (n *namespaceReports) save(ctx context.Context, c client.Client, want []*policyReport) error {
	n.saving.Lock()
	defer n.saving.Unlock()
	needed := map[string]bool{}
	for _, report := range want {
		needed[report.Metadata.Name] = true
		sum, err := report.checksum()
		if err != nil {
			return err
		}
		if saved, ok := n.saved[report.Metadata.Name]; ok && saved.checksum == sum {
			continue
		}
		version, err := write(ctx, c, report, n.saved[report.Metadata.Name].resourceVersion)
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
		old.SetGroupVersionKind(reportVersion.WithKind(reportKind(n.name)))
		old.SetNamespace(n.name)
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
