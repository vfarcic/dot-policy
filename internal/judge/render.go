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

package judge

import (
	"errors"
	"strings"

	"go.yaml.in/yaml/v2"
)

var errTooBig = errors.New("the manifest is too big")

// render returns the object as YAML, or errTooBig as soon as there are more than
// limit bytes. Only rendering tells the size: a few kilobytes of deeply nested
// braces become many megabytes when they are indented.
//
// sigs.k8s.io/yaml writes the same text with the same package, but all of it
// before anyone can look at its size.
func render(object map[string]any, limit int) (string, error) {
	out := limitedWriter{left: limit + 1} // the final line break doesn't count
	encoder := yaml.NewEncoder(&out)
	err := errors.Join(encoder.Encode(object), encoder.Close())
	if out.left < 0 {
		return "", errTooBig
	}
	if err != nil {
		return "", err
	}
	return strings.TrimSuffix(out.text.String(), "\n"), nil
}

type limitedWriter struct {
	text strings.Builder
	left int
}

func (w *limitedWriter) Write(p []byte) (int, error) {
	if w.left -= len(p); w.left < 0 {
		return 0, errTooBig
	}
	return w.text.Write(p)
}
