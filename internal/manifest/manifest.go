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

// Package manifest reads Kubernetes manifests from files.
package manifest

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	yamlv2 "go.yaml.in/yaml/v2"
	utiljson "k8s.io/apimachinery/pkg/util/json"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
	"sigs.k8s.io/yaml"
)

// MaxFileBytes is the size up to which files are read. Bundles of
// CustomResourceDefinitions can have several MiB.
const MaxFileBytes = 8 << 20

// IsFile reports whether the file's extension is one manifests have, in any
// capitals.
func IsFile(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".yaml", ".yml", ".json":
		return true
	}
	return false
}

var (
	// Such as x.yaml.txt and x.yml~.
	manifestName = regexp.MustCompile(`(?i)\.(yaml|yml|json)([^a-z0-9]|$)`)
	apiVersion   = regexp.MustCompile(`(?m)^[ \t\x{FEFF}]*apiVersion[ \t]*:|"apiVersion"[ \t\r\n]*:`)
	kind         = regexp.MustCompile(`(?m)^[ \t\x{FEFF}]*kind[ \t]*:|"kind"[ \t\r\n]*:`)
)

// LooksLikeManifest reports whether a file that isn't one by its extension was
// probably meant to be one, going by its name or its content. Markdown often quotes
// manifests, so only its name counts.
func LooksLikeManifest(fsys fs.FS, name string) bool {
	if manifestName.MatchString(filepath.Base(name)) {
		return true
	}
	if strings.EqualFold(filepath.Ext(name), ".md") {
		return false
	}
	data, err := readLimited(fsys, name)
	return err == nil && apiVersion.Match(data) && kind.Match(data)
}

// ReadFile returns the YAML or JSON documents in a file, without the empty ones.
// Integers become int64, as in what the API server reads.
func ReadFile(path string) ([]map[string]any, error) {
	return ReadFS(osFS{}, path)
}

// osFS takes any path, unlike os.DirFS.
type osFS struct{}

func (osFS) Open(path string) (fs.File, error)     { return os.Open(path) }
func (osFS) Stat(path string) (fs.FileInfo, error) { return os.Stat(path) }

// ReadFS is ReadFile for a file in fsys.
func ReadFS(fsys fs.FS, name string) ([]map[string]any, error) {
	data, err := readLimited(fsys, name)
	if err != nil {
		return nil, err
	}
	// Without a line break at the end, YAMLReader drops the last line if its length is
	// a multiple of the buffer's.
	if !bytes.HasSuffix(data, []byte("\n")) {
		data = append(data, '\n')
	}
	var documents []map[string]any
	reader := utilyaml.NewYAMLReader(bufio.NewReader(bytes.NewReader(data)))
	for {
		text, err := reader.Read()
		if errors.Is(err, io.EOF) {
			return documents, nil
		}
		if errors.As(err, &utilyaml.YAMLSyntaxError{}) {
			// The original quotes the line, which can hold a secret.
			err = errors.New("a line that starts with --- can hold only a comment after it")
		}
		var converted []byte
		if err == nil {
			converted, err = yaml.YAMLToJSONStrict(text)
		}
		if err == nil {
			err = checkSingle(text)
		}
		if err != nil {
			return nil, fmt.Errorf("document %d: %w", len(documents)+1, err)
		}
		if string(converted) == "null" {
			continue
		}
		var document map[string]any
		if utiljson.Unmarshal(converted, &document) != nil {
			return nil, fmt.Errorf("document %d isn't a manifest", len(documents)+1)
		}
		documents = append(documents, document)
	}
}

// checkSingle returns an error if anything follows the first document in text, such
// as after "..." or a JSON object. YAMLToJSONStrict ignores it.
func checkSingle(text []byte) error {
	decoder := yamlv2.NewDecoder(bytes.NewReader(text))
	var document any
	if err := decoder.Decode(&document); errors.Is(err, io.EOF) {
		return nil
	} else if err != nil {
		return err
	}
	if err := decoder.Decode(&document); !errors.Is(err, io.EOF) {
		return errors.New("something follows it: separate documents, also in JSON, with a line that holds only ---")
	}
	return nil
}

// readLimited reads only regular files, because others can block or never end.
func readLimited(fsys fs.FS, name string) ([]byte, error) {
	info, err := fs.Stat(fsys, name) // opening a pipe would already block
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	file, err := fsys.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	// The size isn't always what can be read, for example in /proc.
	data, err := io.ReadAll(io.LimitReader(file, MaxFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxFileBytes {
		return nil, fmt.Errorf("the file is over the limit of %d MiB", MaxFileBytes>>20)
	}
	return data, nil
}
