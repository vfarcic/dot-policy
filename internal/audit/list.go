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
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/runtime/schema"
	utiljson "k8s.io/apimachinery/pkg/util/json"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"

	"github.com/vfarcic/dot-policy/internal/served"
)

// Users decide how many objects there are and how big they are: up to 3 MiB each, and
// twenty times that when they are decoded. Lists are therefore read as a stream, and
// one object after the other is decoded.
const (
	// Objects per request.
	pageSize       = 50
	streamPageSize = 500
	// pageBytes limits the objects that wait in memory, before they are decoded.
	pageBytes = 4 << 20
	// maxObjectBytes is far above what etcd can hold. Only an aggregated API server
	// could send more.
	maxObjectBytes = 16 << 20
)

var (
	errPageFull = errors.New("the page has more bytes than fit in memory")
	errNoPages  = errors.New("the server doesn't split long lists into pages")
	errTooLong  = errors.New("the server sent an object that is too big")
	errNoObject = errors.New("the server sent an empty page, but says that there is more")
	// errAnotherObject keeps an object from being taken for one that was judged.
	errAnotherObject = errors.New("the server sent another object than the one that was asked for")
)

// lister reads lists without decoding them as a whole.
type lister struct{ client rest.Interface }

func newLister(config *rest.Config) (lister, error) {
	config = rest.CopyConfig(config)
	config.ContentType, config.AcceptContentTypes = "application/json", "application/json"
	config.NegotiatedSerializer = clientgoscheme.Codecs.WithoutConversion() // for errors
	if config.QPS == 0 {
		config.QPS = -1 // no limit, as for controller-runtime's clients
	}
	c, err := rest.UnversionedRESTClientFor(config)
	return lister{c}, err
}

// path returns the URL path of a list, in all namespaces if namespace is empty.
func path(version schema.GroupVersion, resource, namespace string) []string {
	segments := []string{"/apis", version.Group, version.Version}
	if version.Group == "" {
		segments = []string{"/api", version.Version}
	}
	if namespace != "" {
		segments = append(segments, "namespaces", namespace)
	}
	return append(segments, resource)
}

func kindPath(k served.Kind, namespace string) []string {
	return path(k.GVK.GroupVersion(), k.Resource.Resource, namespace)
}

type parameters map[string]string

// request reads one page and calls use with every object in it, which it may keep. It
// returns the token for the next page.
func (l lister) request(ctx context.Context, path []string, p parameters, limit int, token string,
	use func(json.RawMessage) error) (next string, err error) {
	request := l.client.Get().AbsPath(path...).Param("limit", strconv.Itoa(limit))
	if token != "" {
		request.Param("continue", token)
	}
	for name, value := range p {
		request.Param(name, value)
	}
	body, err := request.Stream(ctx)
	if err != nil {
		return "", err
	}
	defer func() { _ = body.Close() }()
	return readList(body, use)
}

// objectReader fails when a single object takes too many bytes.
type objectReader struct {
	io.Reader
	left int
}

func (r *objectReader) Read(p []byte) (int, error) {
	if r.left <= 0 {
		return 0, errTooLong
	}
	n, err := r.Reader.Read(p[:min(len(p), r.left)])
	r.left -= n
	return n, err
}

func readList(body io.Reader, use func(json.RawMessage) error) (next string, err error) {
	limited := &objectReader{body, maxObjectBytes}
	decoder := json.NewDecoder(limited)
	expect := func(want json.Delim) error {
		if token, err := decoder.Token(); err != nil {
			return err
		} else if token != want {
			return errors.New("the server didn't send a list")
		}
		return nil
	}
	if err := expect('{'); err != nil {
		return "", err
	}
	for decoder.More() {
		field, err := decoder.Token()
		if err != nil {
			return "", err
		}
		switch field {
		case "items":
			token, err := decoder.Token()
			if err != nil {
				return "", err
			}
			if token == nil { // null
				continue
			}
			if token != json.Delim('[') {
				return "", errors.New("the server didn't send a list")
			}
			for decoder.More() {
				var object json.RawMessage
				if err := decoder.Decode(&object); err != nil {
					return "", err
				}
				limited.left = maxObjectBytes
				if err := use(object); err != nil {
					return "", err
				}
			}
			if err := expect(']'); err != nil {
				return "", err
			}
		case "metadata":
			var metadata struct {
				Continue string `json:"continue"`
			}
			if err := decoder.Decode(&metadata); err != nil {
				return "", err
			}
			next = metadata.Continue
		default:
			var ignored json.RawMessage
			if err := decoder.Decode(&ignored); err != nil {
				return "", err
			}
		}
	}
	return next, expect('}')
}

// each calls use with every object as it arrives. It must be quick, because the API
// server doesn't wait.
func (l lister) each(ctx context.Context, path []string, p parameters, use func(json.RawMessage) error) error {
	var pages pages
	for !pages.done {
		next, err := l.request(ctx, path, p, streamPageSize, pages.token, use)
		if err := pages.advance(next, err); err != nil {
			return err
		}
	}
	return nil
}

// eachPage calls use with some objects at a time, as many as fit into pageBytes, but at
// least one.
func (l lister) eachPage(ctx context.Context, path []string, use func([]json.RawMessage) error) error {
	var pages pages
	limit := pageSize
	for !pages.done {
		var page []json.RawMessage
		bytes := 0
		next, err := l.request(ctx, path, nil, limit, pages.token, func(object json.RawMessage) error {
			if bytes += len(object); len(page) > 0 && bytes > pageBytes {
				return errPageFull
			}
			page = append(page, object)
			return nil
		})
		if errors.Is(err, errPageFull) {
			if len(page) >= limit {
				return errNoPages
			}
			limit = len(page) // the same again, without what doesn't fit
			continue
		}
		read := err == nil
		if err := pages.advance(next, err); err != nil {
			return err
		}
		if !read {
			continue
		}
		if err := use(page); err != nil {
			return err
		}
		limit = min(2*limit, pageSize)
	}
	return nil
}

// pages is the position in a list.
//
// Going through a list can take longer than the API server keeps the snapshot the pages
// come from. The error then carries a token to go on with the current state, which
// can't skip objects that existed all the time.
type pages struct {
	token   string
	resumed bool
	done    bool
}

func (p *pages) advance(next string, err error) error {
	if token := resumeToken(err); token != "" && !p.resumed {
		p.token, p.resumed = token, true
		return nil
	}
	if err != nil {
		return err
	}
	p.token, p.resumed, p.done = next, false, next == ""
	return nil
}

func resumeToken(err error) string {
	var status apierrors.APIStatus
	if apierrors.IsResourceExpired(err) && errors.As(err, &status) {
		return status.Status().Continue
	}
	return ""
}

// one reads a single object. It returns nil if there is none. Audit may list, but not
// get.
func (l lister) one(ctx context.Context, k served.Kind, namespace, name string) (object *unstructured.Unstructured, err error) {
	// Names of RBAC objects can have characters that mean something in a selector.
	selector := fields.OneTermEqualSelector(metav1.ObjectNameField, name).String()
	next, err := l.request(ctx, kindPath(k, namespace), parameters{"fieldSelector": selector}, 1, "",
		func(raw json.RawMessage) error {
			found, err := decode(k, raw)
			if err != nil {
				return err
			}
			if found.GetName() != name || found.GetNamespace() != namespace {
				return errAnotherObject
			}
			object = found
			return nil
		})
	if apierrors.IsNotFound(err) { // the kind was removed
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if object == nil && next != "" { // it may be on another page, so it isn't known to be deleted
		return nil, errNoObject
	}
	return object, nil
}

// decode decodes an object from a list. Those of built-in kinds don't say their kind.
func decode(k served.Kind, raw json.RawMessage) (*unstructured.Unstructured, error) {
	var content map[string]any
	if err := utiljson.Unmarshal(raw, &content); err != nil || content == nil {
		return nil, fmt.Errorf("an object of the kind %s can't be read", k.GVK.Kind) // the reason could quote it
	}
	object := &unstructured.Unstructured{Object: content}
	if object.GetKind() == "" || object.GetAPIVersion() == "" {
		object.SetGroupVersionKind(k.GVK)
	}
	return object, nil
}
