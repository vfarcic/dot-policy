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

package webhook

import (
	"encoding/json"
	"errors"
	"io"

	admissionv1 "k8s.io/api/admission/v1"

	"github.com/vfarcic/dot-policy/internal/judge"
)

const (
	// maxEnvelope is for what comes before the objects. Only the user's groups and other
	// attributes can make that long.
	maxEnvelope = 1 << 20
	// maxBody has room for two objects of the size the API server accepts, 3 MiB, also if
	// its JSON needs six bytes for a character such as "<". Reading them takes little
	// memory.
	maxBody = 40 << 20
)

var (
	errBodyTooBig = errors.New("the request is too big")
	errMalformed  = errors.New("the request isn't an AdmissionReview")
)

// incoming is an admission request that is read as a stream: what it is about comes
// first, then the objects, whose size users decide. The embedded request has everything
// except the objects.
//
// Every value has a decoder of its own, so that objects can be nested as deeply as in the
// API server, which doesn't have to read the request around them.
type incoming struct {
	admissionv1.AdmissionRequest
	body *stream
	size int64
}

// stream is a reader that takes back what a decoder read too much, up to a limit.
type stream struct {
	body  io.Reader
	left  int64
	front []byte
	// exceeded says that there is more than allowed.
	exceeded bool
	// ended returns an error if there is no time left to read more. Others may wait for the
	// memory.
	ended func() error
}

func (s *stream) Read(p []byte) (int, error) {
	if len(s.front) > 0 {
		n := copy(p, s.front)
		if s.front = s.front[n:]; len(s.front) == 0 {
			s.front = nil
		}
		return n, nil
	}
	if s.left <= 0 {
		s.exceeded = true
		return 0, errBodyTooBig
	}
	if s.ended != nil {
		if err := s.ended(); err != nil {
			return 0, err
		}
	}
	n, err := s.body.Read(p[:min(int64(len(p)), s.left)])
	s.left -= int64(n)
	return n, err
}

// next returns the first character that isn't white space.
func (s *stream) next() (byte, error) {
	for {
		if len(s.front) == 0 {
			buffer := make([]byte, 512)
			n, err := s.Read(buffer)
			if n == 0 && err != nil {
				return 0, err
			}
			s.front = buffer[:n]
			continue
		}
		c := s.front[0]
		if s.front = s.front[1:]; c != ' ' && c != '\t' && c != '\n' && c != '\r' {
			return c, nil
		}
	}
}

// decode calls use with a decoder for the next value.
func (s *stream) decode(use func(*json.Decoder) error) error {
	decoder := json.NewDecoder(s)
	if err := use(decoder); err != nil {
		return err
	}
	rest, err := io.ReadAll(decoder.Buffered())
	s.front = append(rest, s.front...)
	return err
}

func (s *stream) value(into any) error {
	return s.decode(func(d *json.Decoder) error { return d.Decode(into) })
}

// start reads the beginning of an object.
func (s *stream) start() error {
	if c, err := s.next(); err != nil || c != '{' {
		return errors.Join(errMalformed, err)
	}
	return nil
}

// field returns the name of the next field, or an empty string at the end of the object.
func (s *stream) field() (string, error) {
	c, err := s.next()
	if err != nil {
		return "", err
	}
	switch c {
	case '}':
		return "", nil
	case ',':
	default:
		s.front = append([]byte{c}, s.front...) // the first field
	}
	var name string
	if err := s.value(&name); err != nil {
		return "", err
	}
	if c, err := s.next(); err != nil || c != ':' || name == "" {
		return "", errors.Join(errMalformed, err)
	}
	return name, nil
}

// readRequest reads what comes before the objects. If there is an error, the request may
// still have its ID, which is what an answer needs.
func readRequest(body io.Reader, size int64) (*incoming, error) {
	if size < 0 || size > maxBody {
		size = maxBody
	}
	q := &incoming{body: &stream{body: body, left: maxEnvelope}, size: size}
	if err := q.readEnvelope(); err != nil {
		return q, q.problem()
	}
	q.body.left = maxBody
	return q, nil
}

// problem doesn't quote the request.
func (q *incoming) problem() error {
	if q.body.exceeded {
		return errBodyTooBig
	}
	return errMalformed
}

func (q *incoming) readEnvelope() error {
	if err := q.body.start(); err != nil {
		return err
	}
	for {
		name, err := q.body.field()
		switch {
		case err != nil:
			return err
		case name == "":
			return errMalformed
		case name == "request":
			if err := q.body.start(); err != nil {
				return err
			}
			return q.readUntil("object")
		}
		if err := q.body.value(new(json.RawMessage)); err != nil {
			return err
		}
	}
}

// readUntil reads the fields up to the value of the given one. The API server writes them
// in the order of the Go type.
func (q *incoming) readUntil(last string) error {
	r := &q.AdmissionRequest
	fields := map[string]any{
		"uid": &r.UID, "kind": &r.Kind, "resource": &r.Resource, "subResource": &r.SubResource, "name": &r.Name,
		"namespace": &r.Namespace, "operation": &r.Operation, "userInfo": &r.UserInfo, "dryRun": &r.DryRun,
	}
	for {
		name, err := q.body.field()
		if err != nil {
			return err
		}
		if name == last {
			if last != "" && (r.UID == "" || r.Operation == "" || r.Resource.Resource == "" || r.UserInfo.Username == "") {
				return errMalformed // they come too late to decide what to do with the objects
			}
			return nil
		}
		if name == "" {
			return errMalformed
		}
		into, ok := fields[name]
		if !ok {
			into = new(json.RawMessage)
		}
		if err := q.body.value(into); err != nil {
			return err
		}
	}
}

// objects reads the rest of the request. It returns the new object with its content, as
// far as that can be judged, and for an update the old one without.
func (q *incoming) objects(hasStatus bool, limit int) (object, old *judge.Object, err error) {
	read := func(keep int) (o *judge.Object) {
		if err == nil {
			err = q.body.decode(func(d *json.Decoder) (err error) {
				o, err = judge.ReadObject(d, hasStatus, keep)
				return err
			})
		}
		return o
	}
	object = read(limit)
	if err == nil {
		err = q.readUntil("oldObject")
	}
	old = read(0)
	if err == nil {
		err = q.readUntil("")
	}
	if err != nil {
		return nil, nil, q.problem()
	}
	if object == nil {
		return nil, nil, errMalformed
	}
	return object, old, nil
}

// skip reads what is left. An answer can get lost if it is sent before the whole request
// has arrived, and the API server would then admit it.
func (q *incoming) skip() {
	_, _ = io.Copy(io.Discard, io.LimitReader(q.body.body, 2*maxBody))
}
