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
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/yaml"
)

// Files holds the schemas of CRDs read from files.
type Files struct {
	schemas map[schema.GroupVersionKind]*apiextensionsv1.JSONSchemaProps
}

// ReadFiles reads every .yaml, .yml and .json file in dir. Each must hold one
// CustomResourceDefinition.
func ReadFiles(dir string) (*Files, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	files := &Files{schemas: map[schema.GroupVersionKind]*apiextensionsv1.JSONSchemaProps{}}
	for _, entry := range entries {
		switch filepath.Ext(entry.Name()) {
		case ".yaml", ".yml", ".json":
		default:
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
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var definition apiextensionsv1.CustomResourceDefinition
	if err := yaml.Unmarshal(data, &definition); err != nil {
		return err
	}
	if definition.Kind != "CustomResourceDefinition" || definition.Spec.Names.Kind == "" {
		return errors.New("not a CustomResourceDefinition")
	}
	for _, version := range definition.Spec.Versions {
		if version.Schema == nil || version.Schema.OpenAPIV3Schema == nil {
			continue
		}
		f.schemas[schema.GroupVersionKind{
			Group: definition.Spec.Group, Version: version.Name, Kind: definition.Spec.Names.Kind,
		}] = version.Schema.OpenAPIV3Schema
	}
	return nil
}

// Schema returns nil when no file defines the kind, as for built-in kinds.
func (f *Files) Schema(_ context.Context, kind schema.GroupVersionKind) (*apiextensionsv1.JSONSchemaProps, error) {
	return f.schemas[kind], nil
}
