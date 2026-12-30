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

// Package crd holds the CustomResourceDefinition of Rule, for programs that
// validate rules without a cluster.
package crd

import _ "embed"

// Rules is the CustomResourceDefinition of Rule as YAML.
//
//go:embed bases/policy.devopstoolkit.ai_rules.yaml
var Rules []byte
