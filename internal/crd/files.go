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
	schemas map[schema.GroupVersionKind]*apiextensionsv1.JSONSchemaProps
	kinds   map[schema.GroupVersionKind]kinds.Kind
}

// ReadFiles reads every .yaml, .yml and .json file in dir. They must hold nothing
// but CustomResourceDefinitions.
func ReadFiles(dir string) (*Files, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	files := &Files{
		schemas: map[schema.GroupVersionKind]*apiextensionsv1.JSONSchemaProps{},
		kinds:   map[schema.GroupVersionKind]kinds.Kind{},
	}
	for _, entry := range entries {
		if !manifest.IsFile(entry.Name()) {
			continue
		}
		path := filepath.Join(dir, entry.Name())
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
	for _, document := range documents {
		var definition apiextensionsv1.CustomResourceDefinition
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(document, &definition); err != nil {
			return err
		}
		if definition.Kind != "CustomResourceDefinition" || definition.Spec.Names.Kind == "" {
			return errNotCRD
		}
		f.add(definition.Spec)
	}
	return nil
}

func (f *Files) add(definition apiextensionsv1.CustomResourceDefinitionSpec) {
	for _, version := range definition.Versions {
		gvk := schema.GroupVersionKind{Group: definition.Group, Version: version.Name, Kind: definition.Names.Kind}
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
