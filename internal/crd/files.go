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

// Package crd reads the schemas of custom resources and describes their fields.
package crd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/vfarcic/dot-policy/internal/kinds"
	"github.com/vfarcic/dot-policy/internal/manifest"
)

var errNotCRD = errors.New("not a CustomResourceDefinition")

// Files holds what CRDs read from files define.
type Files struct {
	// Ignored are the paths of subfolders, and of files that look like manifests but
	// have another extension.
	Ignored []string

	// defined has "kind" or "plural", the name and the group of what was read.
	defined map[[3]string]bool
	schemas map[schema.GroupVersionKind]*apiextensionsv1.JSONSchemaProps
	kinds   map[schema.GroupVersionKind]kinds.Kind
}

// ReadFiles reads every .yaml, .yml and .json file in dir, but not in subfolders. They must hold nothing
// but CustomResourceDefinitions, each of them only once and none for a kind that is
// built into Kubernetes.
func ReadFiles(dir string) (*Files, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	files := &Files{
		defined: map[[3]string]bool{},
		schemas: map[schema.GroupVersionKind]*apiextensionsv1.JSONSchemaProps{},
		kinds:   map[schema.GroupVersionKind]kinds.Kind{},
	}
	for _, entry := range entries {
		path := filepath.Join(dir, entry.Name())
		if !manifest.IsFile(entry.Name()) {
			info, err := os.Stat(path) // not entry, which doesn't follow links
			if err == nil && info.IsDir() || manifest.LooksLikeManifest(os.DirFS(dir), entry.Name()) {
				files.Ignored = append(files.Ignored, path)
			}
			continue
		}
		if err := files.read(path); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
	}
	return files, nil
}

func (f *Files) read(path string) error {
	documents, err := manifest.ReadFile(path)
	if err != nil {
		return err
	}
	if len(documents) == 0 {
		return errNotCRD
	}
	for i, document := range documents {
		var definition apiextensionsv1.CustomResourceDefinition
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(document, &definition); err != nil {
			return err
		}
		if definition.APIVersion != apiextensionsv1.SchemeGroupVersion.String() ||
			definition.Kind != "CustomResourceDefinition" {
			return errNotCRD
		}
		if err := f.add(definition.Spec); err != nil {
			return fmt.Errorf("document %d: %w", i+1, err)
		}
	}
	return nil
}

func (f *Files) add(definition apiextensionsv1.CustomResourceDefinitionSpec) error {
	if definition.Group == "" || definition.Names.Kind == "" || definition.Names.Plural == "" {
		return errors.New("spec.group, spec.names.kind and spec.names.plural are required")
	}
	if definition.Scope != apiextensionsv1.NamespaceScoped && definition.Scope != apiextensionsv1.ClusterScoped {
		return fmt.Errorf("spec.scope must be %s or %s, not %q",
			apiextensionsv1.NamespaceScoped, apiextensionsv1.ClusterScoped, definition.Scope)
	}
	for _, key := range [][3]string{
		{"kind", definition.Names.Kind, definition.Group}, {"plural", definition.Names.Plural, definition.Group},
	} {
		if f.defined[key] {
			return fmt.Errorf("the %s %s.%s is already defined", key[0], key[1], key[2])
		}
		f.defined[key] = true
	}
	kind := schema.GroupKind{Group: definition.Group, Kind: definition.Names.Kind}
	if kinds.IsBuiltIn(kind) { // in any version: the API server wouldn't accept another one either
		return fmt.Errorf("%s is built into Kubernetes", kind)
	}
	for _, version := range definition.Versions {
		gvk := kind.WithVersion(version.Name)
		if version.Served {
			f.kinds[gvk] = kinds.Kind{
				Resource:   definition.Names.Plural,
				Namespaced: definition.Scope == apiextensionsv1.NamespaceScoped,
				HasStatus:  version.Subresources != nil && version.Subresources.Status != nil,
			}
		}
		if version.Schema != nil && version.Schema.OpenAPIV3Schema != nil {
			f.schemas[gvk] = version.Schema.OpenAPIV3Schema
		}
	}
	return nil
}

// Kind returns false when no file defines the kind, or its version isn't served.
func (f *Files) Kind(gvk schema.GroupVersionKind) (kinds.Kind, bool) {
	kind, ok := f.kinds[gvk]
	return kind, ok
}

// Schema returns nil when no file defines the kind, as for built-in kinds.
func (f *Files) Schema(_ context.Context, kind schema.GroupVersionKind) (*apiextensionsv1.JSONSchemaProps, error) {
	return f.schemas[kind], nil
}
