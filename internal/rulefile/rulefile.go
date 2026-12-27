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

// Package rulefile reads Rules from files and validates them as the API server
// would, with the schema of their CustomResourceDefinition.
package rulefile

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	"k8s.io/apiextensions-apiserver/pkg/apis/apiextensions"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	structuralschema "k8s.io/apiextensions-apiserver/pkg/apiserver/schema"
	"k8s.io/apiextensions-apiserver/pkg/apiserver/schema/cel"
	"k8s.io/apiextensions-apiserver/pkg/apiserver/schema/defaulting"
	"k8s.io/apiextensions-apiserver/pkg/apiserver/schema/listtype"
	"k8s.io/apiextensions-apiserver/pkg/apiserver/schema/objectmeta"
	"k8s.io/apiextensions-apiserver/pkg/apiserver/schema/pruning"
	"k8s.io/apiextensions-apiserver/pkg/apiserver/validation"
	metavalidation "k8s.io/apimachinery/pkg/api/validation"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/validation/field"
	celconfig "k8s.io/apiserver/pkg/apis/cel"
	"sigs.k8s.io/yaml"

	policyv1alpha1 "github.com/vfarcic/dot-policy/api/v1alpha1"
	configcrd "github.com/vfarcic/dot-policy/config/crd"
	"github.com/vfarcic/dot-policy/internal/manifest"
)

const kind = "Rule"

// Read returns the Rules in a file, with their defaults set. A file that holds
// anything else is an error.
func Read(ctx context.Context, path string) ([]policyv1alpha1.Rule, error) {
	documents, err := manifest.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(documents) == 0 {
		return nil, errors.New("there is no Rule in the file")
	}
	rules := make([]policyv1alpha1.Rule, len(documents))
	var errs []error
	for i, document := range documents {
		rule, err := Validate(ctx, document)
		if err != nil {
			errs = append(errs, fmt.Errorf("document %d: %w", i+1, err))
			continue
		}
		rules[i] = *rule
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return rules, nil
}

// Validate sets the defaults in obj and validates it like a request to create it.
// Unknown fields are errors, as they are for kubectl.
func Validate(ctx context.Context, obj map[string]any) (*policyv1alpha1.Rule, error) {
	apiVersion, _ := obj["apiVersion"].(string)
	if want := policyv1alpha1.SchemeGroupVersion.String(); apiVersion != want || obj["kind"] != kind {
		return nil, fmt.Errorf("not a Rule: apiVersion must be %s and kind %s", want, kind)
	}
	v, err := load()
	if err != nil {
		return nil, err
	}
	// The order is the API server's.
	defaulting.Default(obj, v.structural)
	meta, _, unknown, err := objectmeta.GetObjectMetaWithOptions(obj, objectmeta.ObjectMetaOptions{ReturnUnknownFieldPaths: true})
	if err != nil {
		return nil, fmt.Errorf("metadata: %w", err)
	}
	if meta == nil || meta.Name == "" {
		return nil, errors.New("metadata.name is required")
	}
	unknown = append(unknown, pruning.PruneWithOptions(obj, v.structural, true,
		structuralschema.UnknownFieldPathOptions{TrackUnknownFieldPaths: true})...)
	if len(unknown) > 0 {
		slices.Sort(unknown)
		return nil, fmt.Errorf("unknown fields: %s", strings.Join(unknown, ", "))
	}
	defaulting.PruneNonNullableNullsWithoutDefaults(obj, v.structural)

	meta.Namespace = "" // the API server ignores it
	errs := metavalidation.ValidateObjectMeta(meta, false, metavalidation.NameIsDNSSubdomain, field.NewPath("metadata"))
	errs = append(errs, validation.ValidateCustomResource(nil, obj, v.schema)...)
	errs = append(errs, listtype.ValidateListSetsAndMaps(nil, v.structural, obj)...)
	if len(errs) == 0 { // CEL expects what the schema allows
		errs, _ = v.cel.Validate(ctx, nil, v.structural, obj, nil, celconfig.RuntimeCELCostBudget)
	}
	if len(errs) > 0 {
		return nil, errs.ToAggregate()
	}
	var rule policyv1alpha1.Rule
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(obj, &rule); err != nil {
		return nil, err
	}
	return &rule, nil
}

type validator struct {
	structural *structuralschema.Structural
	schema     validation.SchemaValidator
	cel        *cel.Validator
}

var load = sync.OnceValues(func() (validator, error) {
	var definition apiextensionsv1.CustomResourceDefinition
	if err := yaml.Unmarshal(configcrd.Rules, &definition); err != nil {
		return validator{}, err
	}
	for _, version := range definition.Spec.Versions {
		if version.Name != policyv1alpha1.SchemeGroupVersion.Version {
			continue
		}
		var props apiextensions.JSONSchemaProps
		if err := apiextensionsv1.Convert_v1_JSONSchemaProps_To_apiextensions_JSONSchemaProps(
			version.Schema.OpenAPIV3Schema, &props, nil); err != nil {
			return validator{}, err
		}
		structural, err := structuralschema.NewStructural(&props)
		if err != nil {
			return validator{}, err
		}
		schema, _, err := validation.NewSchemaValidator(&props)
		if err != nil {
			return validator{}, err
		}
		return validator{structural, schema, cel.NewValidator(structural, true, celconfig.PerCallLimit)}, nil
	}
	return validator{}, errors.New("the CustomResourceDefinition of Rule lacks the version")
})
