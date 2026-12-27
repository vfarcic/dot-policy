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
	"bufio"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"hash"
	"slices"

	"github.com/vfarcic/dot-policy/internal/redact"
)

const (
	// maxDepth is far above what any real manifest needs. Work on nested values is
	// recursive in many places.
	maxDepth = 1000
	// maxNumber is above the length of any number the API server writes.
	maxNumber = 64
)

// ErrNotObject is returned for JSON that isn't an object. The error doesn't quote it.
var ErrNotObject = errors.New("the request has no valid object")

type digest [sha256.Size]byte

// Object is what is known about an object that was read as a stream. Decoding one of
// 3 MiB takes a hundred, so only what can be judged is kept.
type Object struct {
	// Content is the object without what Kubernetes maintains. It is nil if it wasn't
	// asked for, or if it can't be judged.
	Content map[string]any
	// TooBig says that Content would be bigger than the limit as YAML.
	TooBig bool
	// TooDeep says that Content is nested too deeply.
	TooDeep bool
	// Name and Owners, the owner references, are known even if Content isn't kept,
	// unless the owners alone are too big.
	Name   string
	Owners any

	// Hashes of the fields, without what Kubernetes maintains. The API server writes the
	// old and the new object of a request the same way, so that equal fields have equal
	// hashes.
	fields, metadata map[string]digest
	finalizers       []string
	deleted          bool
}

// ReadObject reads one object, or null, for which it returns nil. If keep isn't 0,
// Content is kept unless it needs more than that many bytes as YAML. The status is left
// out if Kubernetes maintains it.
func ReadObject(decoder *json.Decoder, hasStatusSubresource bool, keep int) (*Object, error) {
	decoder.UseNumber()
	r := &objectReader{decoder: decoder, limit: keep, hash: sha256.New()}
	r.out = bufio.NewWriter(r.hash)
	token, err := decoder.Token()
	if err != nil {
		return nil, ErrNotObject
	}
	if token == nil {
		return nil, nil
	}
	if token != json.Delim('{') {
		return nil, ErrNotObject
	}
	o := &Object{fields: map[string]digest{}, metadata: map[string]digest{}}
	r.object = o
	content := map[string]any{}
	err = r.eachField(func(field string) error {
		if field == metadataField {
			value, err := r.readMetadata()
			if err == nil && value != nil {
				content[field] = value
			}
			return err
		}
		maintained := field == statusField && hasStatusSubresource
		value, sum, _, err := r.value(field, !maintained, "")
		if err != nil || maintained {
			return err
		}
		o.fields[field] = sum
		content[field] = value
		return nil
	})
	if err != nil {
		return nil, ErrNotObject // the reason could quote it
	}
	if keep > 0 && !o.TooBig && !o.TooDeep {
		o.Content = content
	}
	return o, nil
}

// Hash identifies the object, without what Kubernetes maintains.
func (o *Object) Hash() [sha256.Size]byte {
	if o == nil {
		return digest{}
	}
	h := sha256.New()
	for _, fields := range []map[string]digest{o.fields, o.metadata} {
		names := make([]string, 0, len(fields))
		for name := range fields {
			names = append(names, name)
		}
		slices.Sort(names)
		_ = binary.Write(h, binary.LittleEndian, uint64(len(names))) // a hash has no errors
		for _, name := range names {
			sum, value := sha256.Sum256([]byte(name)), fields[name]
			h.Write(sum[:])
			h.Write(value[:])
		}
	}
	for _, finalizer := range o.finalizers {
		sum := sha256.Sum256([]byte(finalizer))
		h.Write(sum[:])
	}
	return digest(h.Sum(nil))
}

type objectReader struct {
	object  *Object
	decoder *json.Decoder
	limit   int    // of size, 0 if nothing is kept
	size    int    // at least this many bytes as YAML
	text    string // the last string that was a value
	hash    hash.Hash
	out     *bufio.Writer // to hash
}

func (r *objectReader) eachField(use func(string) error) error {
	for {
		token, err := r.decoder.Token()
		if err != nil {
			return err
		}
		if token == json.Delim('}') {
			return nil
		}
		field, ok := token.(string)
		if !ok {
			return ErrNotObject
		}
		if err := use(field); err != nil {
			return err
		}
	}
}

// readMetadata returns nil if there is none.
func (r *objectReader) readMetadata() (map[string]any, error) {
	token, err := r.decoder.Token()
	if err != nil {
		return nil, err
	}
	if token == nil {
		return nil, nil
	}
	if token != json.Delim('{') {
		return nil, ErrNotObject
	}
	r.add(len(metadataField) + 1)
	metadata := map[string]any{}
	err = r.eachField(func(field string) error {
		maintained := slices.Contains(maintainedMetadata, field)
		skip := ""
		if field == "annotations" {
			skip = redact.LastAppliedAnnotation // the judges don't get it
		}
		size, tooBig, tooDeep := r.size, r.object.TooBig, r.object.TooDeep
		if field == "ownerReferences" {
			r.size, r.object.TooBig, r.object.TooDeep = 0, false, false
		}
		value, sum, empty, err := r.value(field, !maintained, skip)
		if err != nil {
			return err
		}
		switch field {
		case "ownerReferences":
			r.object.Owners = value
			r.object.TooBig, r.object.TooDeep = tooBig || r.object.TooBig, tooDeep || r.object.TooDeep
			r.add(size)
		case "name":
			r.object.Name = r.text
		case "deletionTimestamp":
			r.object.deleted = !empty
		}
		if maintained {
			return nil
		}
		if field == finalizersField {
			var ok bool
			if r.object.finalizers, ok = value.([]string); !ok && !empty {
				return ErrNotObject
			}
			list := make([]any, len(r.object.finalizers))
			for i, finalizer := range r.object.finalizers {
				list[i] = finalizer
			}
			metadata[field] = list
			return nil
		}
		if !empty { // the same as absent
			r.object.metadata[field] = sum
		}
		metadata[field] = value
		return nil
	})
	return metadata, err
}

func (r *objectReader) add(bytes int) {
	r.size += bytes
	// The line break at the end doesn't count, and there is a little to spare.
	if r.limit > 0 && r.size > r.limit+8 {
		r.object.TooBig = true
	}
}

// container is an object or a list that is being read.
type container struct {
	object map[string]any // nil for a list
	list   []any
	key    string
	hasKey bool
}

func (c *container) add(value any) {
	if c.object == nil {
		c.list = append(c.list, value)
		return
	}
	c.object[c.key], c.hasKey = value, false
}

func (c *container) value() any {
	if c.object == nil {
		return c.list
	}
	return c.object
}

// builder puts the tokens of a value together. The key skip of the outer object is left
// out.
type builder struct {
	*objectReader
	skip  string
	stack []*container
	done  any
}

// skips reports whether the next value is the one to leave out.
func (b *builder) skips() bool {
	return b.skip != "" && len(b.stack) == 1 && b.stack[0].hasKey && b.stack[0].key == b.skip
}

func (b *builder) token(token json.Token) {
	var top *container
	if len(b.stack) > 0 {
		top = b.stack[len(b.stack)-1]
	}
	done := token
	switch t := token.(type) {
	case json.Delim:
		if t == '{' || t == '[' {
			if top != nil && top.object == nil {
				b.add(1)
			}
			c := &container{list: []any{}}
			if t == '{' {
				c.object = map[string]any{}
			}
			b.stack = append(b.stack, c)
			return
		}
		done, b.stack = top.value(), b.stack[:len(b.stack)-1]
	case string:
		if top != nil && top.object != nil && !top.hasKey {
			top.key, top.hasKey = t, true
			if !b.skips() {
				b.add(len(t) + 1)
			}
			return
		}
		if !b.skips() {
			b.add(len(t) + 1)
		}
	case json.Number:
		if b.add(1); len(t) > maxNumber {
			b.object.TooBig = true
		}
	default:
		b.add(1)
	}
	switch {
	case len(b.stack) == 0:
		b.done = done
	case b.skips():
		b.stack[0].hasKey = false
	default:
		b.stack[len(b.stack)-1].add(done)
	}
}

// value reads the value of a field. sum is its hash, and empty says that it is null, "",
// {} or []. The value is nil if it isn't kept. The key skip of an object is left out of
// it, but not of the hash. The value of the finalizers is always kept, as []string.
func (r *objectReader) value(field string, keep bool, skip string) (value any, sum digest, empty bool, err error) {
	r.hash.Reset()
	r.out.Reset(r.hash)
	defer func() {
		_ = r.out.Flush() // a hash has no errors
		r.hash.Sum(sum[:0])
	}()
	if keep {
		r.add(len(field) + 1)
	}
	keep = keep && r.limit > 0
	finalizers := []string{}
	b := builder{objectReader: r, skip: skip}
	depth := 0
	for tokens := 0; ; tokens++ {
		token, err := r.decoder.Token()
		if err != nil {
			return nil, sum, false, err
		}
		r.write(token)
		switch t := token.(type) {
		case json.Delim:
			if t == '}' || t == ']' {
				depth--
			} else if depth++; keep && depth > maxDepth {
				r.object.TooDeep = true
			}
		case string:
			if r.text = t; field == finalizersField && depth == 1 {
				finalizers = append(finalizers, t)
			}
		}
		if keep = keep && !r.object.TooBig && !r.object.TooDeep; keep {
			b.token(token)
		} else {
			b.stack, b.done = nil, nil
		}
		if depth > 0 {
			continue
		}
		empty = tokens == 1 || token == nil || token == ""
		if _, isDelim := token.(json.Delim); isDelim && !empty && field == finalizersField {
			return finalizers, sum, false, nil
		}
		return b.done, sum, empty, nil
	}
}

// write adds a token to the hash.
func (r *objectReader) write(token json.Token) {
	text, kind := "", byte('0')
	switch t := token.(type) {
	case json.Delim:
		_ = r.out.WriteByte(byte(t)) // a hash has no errors
		return
	case string:
		text, kind = t, 's'
	case json.Number:
		text, kind = string(t), 'n'
	case bool:
		if kind = 'f'; t {
			kind = 't'
		}
	}
	var length [9]byte
	length[0] = kind
	binary.LittleEndian.PutUint64(length[1:], uint64(len(text)))
	_, _ = r.out.Write(length[:])
	_, _ = r.out.WriteString(text)
}
