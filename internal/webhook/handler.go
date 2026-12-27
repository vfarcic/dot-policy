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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"golang.org/x/sync/semaphore"
	admissionv1 "k8s.io/api/admission/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"

	policyv1alpha1 "github.com/vfarcic/dot-policy/api/v1alpha1"
	"github.com/vfarcic/dot-policy/internal/judge"
	"github.com/vfarcic/dot-policy/internal/match"
	"github.com/vfarcic/dot-policy/internal/metrics"
)

const (
	// timeout is the most Kubernetes allows. It is set in the webhook configuration,
	// and the API server sends what is left of it with every request.
	timeout = 30 * time.Second
	// answerTime is left to answer after the judges had their time.
	answerTime = 3 * time.Second
	// maxWait is how long a request waits for a share of the judges.
	maxWait = 10 * time.Second
	// maxBody has room for two objects of the size the API server accepts, 3 MiB.
	maxBody = 7 << 20
	// largeBody is the size from which requests share maxLarge bytes. Reading an object
	// takes many times its size in memory, and somebody who sends many large ones could
	// otherwise bring dot-policy down, after which everything is admitted.
	largeBody = 256 << 10
	maxLarge  = 2 * maxBody
	// startOfBody has the ID of a request.
	startOfBody = 4 << 10
)

// decision is the answer to a request.
type decision struct {
	allowed bool
	// reason is for logs and metrics.
	reason   metrics.AdmissionReason
	code     int32 // if it is denied
	message  string
	warnings []string
	rules    []string // that weren't followed or couldn't be judged
}

func admit(reason metrics.AdmissionReason) decision { return decision{allowed: true, reason: reason} }

// admissionHandler answers admission requests.
type admissionHandler struct {
	reader             client.Reader // has a cache
	engine             *judge.Engine // nil if there are no judges
	noEngine           string        // says why
	kinds              *kindCache
	limits             *limiter
	large              *semaphore.Weighted
	excludedNamespaces []string
	ownNamespace       string
	// unjudged is called with the rules that something was admitted without.
	unjudged func([]*policyv1alpha1.Rule)
	now      func() time.Time
	log      logr.Logger
}

// ServeHTTP answers with an HTTP error if dot-policy itself fails. The API server then
// does what the webhook configuration says for the case that dot-policy is down.
func (h *admissionHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	fail := func(status int, err error) {
		h.log.Error(err, "Could not answer an admission request")
		metrics.Admission(false, metrics.AdmissionError, time.Since(started))
		http.Error(w, "dot-policy could not answer the admission request", status)
	}
	defer func() {
		if p := recover(); p != nil {
			// The value could quote the manifest.
			fail(http.StatusInternalServerError, fmt.Errorf("panic (%T)\n%s", p, debug.Stack()))
		}
	}()

	ctx, cancel := context.WithTimeout(r.Context(), budget(r))
	defer cancel()
	if r.ContentLength < 0 || r.ContentLength > largeBody {
		size := r.ContentLength
		if size < 0 || size > maxBody {
			size = maxBody
		}
		waiting, cancel := context.WithTimeout(ctx, maxWait)
		defer cancel()
		if h.large.Acquire(waiting, size) != nil {
			// An error would admit it, and flooding would be a way around the rules. The
			// answer needs only the ID at the start of the request.
			start, _ := io.ReadAll(io.LimitReader(r.Body, startOfBody))
			uid, ok := requestID(start)
			if !ok {
				fail(http.StatusServiceUnavailable, errors.New("there are too many large requests"))
				return
			}
			h.respond(w, r, started, &admissionv1.AdmissionRequest{UID: uid}, tooMany())
			return
		}
		defer h.large.Release(size)
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil {
		fail(http.StatusBadRequest, errors.New("the request couldn't be read"))
		return
	}
	var review admissionv1.AdmissionReview
	if len(body) > maxBody {
		// The answer needs the request's ID, which is at its start.
		uid, ok := requestID(body)
		if !ok {
			fail(http.StatusRequestEntityTooLarge, errors.New("the request is too big and has no ID"))
			return
		}
		review.Request = &admissionv1.AdmissionRequest{UID: uid}
	} else if err := json.Unmarshal(body, &review); err != nil || review.Request == nil {
		fail(http.StatusBadRequest, errors.New("the request isn't an AdmissionReview"))
		return
	}

	var d decision
	if len(body) > maxBody {
		d = tooBig(fmt.Sprintf("the request is too big to judge: the limit is %d MiB", maxBody>>20))
	} else if d, err = h.review(ctx, review.Request); err != nil {
		fail(http.StatusInternalServerError, err)
		return
	}
	h.respond(w, r, started, review.Request, d)
}

func (h *admissionHandler) respond(w http.ResponseWriter, r *http.Request, started time.Time,
	request *admissionv1.AdmissionRequest, d decision) {
	if r.URL.Path == blockingPath {
		d.warnings = nil // the other entry has them
	} else {
		metrics.Admission(d.allowed, d.reason, time.Since(started))
		h.record(request, d)
	}

	response := &admissionv1.AdmissionResponse{UID: request.UID, Allowed: d.allowed, Warnings: d.warnings}
	if !d.allowed {
		response.Result = &metav1.Status{
			Status: metav1.StatusFailure, Code: d.code, Reason: statusReason(d.code), Message: d.message,
		}
	}
	w.Header().Set("Content-Type", "application/json")
	answer := admissionv1.AdmissionReview{
		APIVersion: admissionv1.SchemeGroupVersion.String(), Kind: "AdmissionReview", Response: response,
	}
	if err := json.NewEncoder(w).Encode(answer); err != nil {
		h.log.Info("The API server didn't wait for the answer", "error", err.Error())
	}
}

func statusReason(code int32) metav1.StatusReason {
	switch code {
	case http.StatusTooManyRequests:
		return metav1.StatusReasonTooManyRequests
	case http.StatusServiceUnavailable:
		return metav1.StatusReasonServiceUnavailable
	}
	return metav1.StatusReasonForbidden
}

// requestID reads the ID of a request that is too big to be read as a whole.
func requestID(body []byte) (id uid, ok bool) {
	decoder := json.NewDecoder(bytes.NewReader(body))
	depth := 0
	for {
		token, err := decoder.Token()
		if err != nil {
			return "", false
		}
		switch t := token.(type) {
		case json.Delim:
			if t == '{' || t == '[' {
				depth++
			} else {
				depth--
			}
		case string:
			// Only the object, which comes later, could have another one on this level.
			if depth == 2 && t == "uid" {
				value, err := decoder.Token()
				text, isText := value.(string)
				return uid(text), err == nil && isText
			}
		}
	}
}

// budget returns how long judging may take: what the API server waits, without the
// time to answer.
func budget(r *http.Request) time.Duration {
	left := timeout
	if given, err := time.ParseDuration(r.URL.Query().Get("timeout")); err == nil && given > 0 {
		left = min(left, given)
	}
	return left - min(answerTime, left/4)
}

// record logs what somebody may ask about later. It never logs the message, which can
// quote the manifest.
func (h *admissionHandler) record(request *admissionv1.AdmissionRequest, d decision) {
	log := h.log.WithValues("reason", d.reason, "operation", request.Operation, "group", request.Resource.Group,
		"resource", request.Resource.Resource, "subresource", request.SubResource, "namespace", request.Namespace,
		"name", request.Name, "rules", d.rules, "dryRun", isDryRun(request))
	switch {
	case !d.allowed:
		log.Info("Denied")
	case d.reason == metrics.AdmissionUnjudged || d.reason == metrics.AdmissionExempted:
		log.Info("Admitted without judging")
	default:
		log.V(1).Info("Admitted")
	}
}

func isDryRun(request *admissionv1.AdmissionRequest) bool {
	return request.DryRun != nil && *request.DryRun
}

// review decides about a request. An error means that dot-policy failed.
func (h *admissionHandler) review(ctx context.Context, request *admissionv1.AdmissionRequest) (decision, error) {
	if request.Operation != admissionv1.Create && request.Operation != admissionv1.Update {
		return admit(metrics.AdmissionNotCovered), nil
	}
	resource, hasStatus := h.resource(request)
	rules, err := h.enforced(ctx, resource)
	if err != nil {
		return decision{}, err
	}
	if len(rules) == 0 {
		return admit(metrics.AdmissionNotCovered), nil
	}
	object, err := decode(request.Object.Raw)
	if err != nil {
		return decision{}, err
	}
	u := &unstructured.Unstructured{Object: object}
	if isOwnCRD(resource, u.GetName()) {
		return admit(metrics.AdmissionNotCovered), nil
	}
	if match.IsKubernetes(request.UserInfo.Username) {
		if rules = h.byKubernetes(request, resource, u, rules); len(rules) == 0 {
			return admit(metrics.AdmissionKubernetes), nil
		}
	}
	if request.Operation == admissionv1.Update {
		before, err := decode(request.OldObject.Raw)
		if err != nil {
			return decision{}, err
		}
		switch judge.Compare(before, object, hasStatus) {
		case judge.Unchanged:
			return admit(metrics.AdmissionUnchanged), nil
		case judge.FinalizersRemoved:
			return admit(metrics.AdmissionDeleting), nil
		}
	}
	if rules, err = h.notExempted(ctx, resource, u.GetName(), rules); err != nil {
		return decision{}, err
	}
	if len(rules) == 0 {
		return admit(metrics.AdmissionExempted), nil
	}

	s := &submission{admissionHandler: h, request: request, resource: resource, object: u, hasStatus: hasStatus, rules: rules}
	return s.judge(ctx)
}

// resource returns what the request acts on, and whether the resource has the status
// subresource.
func (h *admissionHandler) resource(request *admissionv1.AdmissionRequest) (match.Resource, bool) {
	r := match.Resource{
		Group: request.Resource.Group, Resource: request.Resource.Resource, Subresource: request.SubResource,
		Namespace: request.Namespace,
	}
	gvk := schema.GroupVersionKind{Group: request.Kind.Group, Version: request.Kind.Version, Kind: request.Kind.Kind}
	kind, ok := h.kinds.find(gvk, schema.GroupResource{Group: r.Group, Resource: r.Resource})
	if !ok {
		// Its scope still shows: only requests for Namespaces have a namespace without
		// being in one. The status counts as something users wrote.
		r.Namespaced = r.Namespace != "" && (r.Group != "" || r.Resource != "namespaces")
		return r, false
	}
	r.Namespaced = kind.Namespaced
	return r, kind.HasStatus
}

// decode keeps numbers as they are written, so that no two different ones are equal.
// The errors don't quote the object.
func decode(raw []byte) (map[string]any, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var object map[string]any
	if err := decoder.Decode(&object); err != nil || object == nil {
		return nil, errors.New("the request has no valid object")
	}
	return object, nil
}

// enforced returns the rules in Enforce mode that cover the resource. Rules in Audit
// mode are left to audit: judging them here could take another request to the LLM,
// which users would pay for and wait for.
func (h *admissionHandler) enforced(ctx context.Context, r match.Resource) ([]*policyv1alpha1.Rule, error) {
	var list policyv1alpha1.RuleList
	if err := h.reader.List(ctx, &list); err != nil {
		return nil, fmt.Errorf("listing the rules: %w", err)
	}
	var rules []*policyv1alpha1.Rule
	for i := range list.Items {
		if rule := &list.Items[i]; isEnforced(rule) && match.Covers(rule.Spec.Match, r, h.excludedNamespaces) {
			rules = append(rules, rule)
		}
	}
	slices.SortFunc(rules, func(a, b *policyv1alpha1.Rule) int { return strings.Compare(a.Name, b.Name) })
	return rules, nil
}

func isEnforced(rule *policyv1alpha1.Rule) bool {
	return rule.Spec.Mode == policyv1alpha1.EnforceMode && rule.DeletionTimestamp == nil
}

func blocksOnFailure(rule *policyv1alpha1.Rule) bool {
	return rule.Spec.OnJudgeFailure == policyv1alpha1.BlockOnJudgeFailure
}

// ownCRDSuffix ends the names of dot-policy's own CustomResourceDefinitions.
var ownCRDSuffix = "." + policyv1alpha1.SchemeGroupVersion.Group

// isOwnCRD keeps rules from getting in the way of repairing dot-policy.
func isOwnCRD(r match.Resource, name string) bool {
	return r.Group == crdGroup && r.Resource == crdResource && strings.HasSuffix(name, ownCRDSuffix)
}

// byKubernetes returns the rules that apply to what one of Kubernetes' own components
// writes: those that didn't see the object's owner. Otherwise a rule that names only
// pods could be avoided by creating a Deployment.
func (h *admissionHandler) byKubernetes(request *admissionv1.AdmissionRequest, r match.Resource, object *unstructured.Unstructured,
	rules []*policyv1alpha1.Rule) []*policyv1alpha1.Rule {
	gr := schema.GroupResource{Group: r.Group, Resource: r.Resource}
	if request.UserInfo.Username == match.APIServer || request.Operation != admissionv1.Create ||
		match.IsCreatedWithoutOwner(gr, object.GetName()) {
		return nil
	}
	ownerResource, _, ok := match.OwnerOf(gr, object)
	if !ok {
		return rules
	}
	owner := match.Resource{
		Group: ownerResource.Group, Resource: ownerResource.Resource, Namespaced: true, Namespace: r.Namespace,
	}
	return slices.DeleteFunc(rules, func(rule *policyv1alpha1.Rule) bool {
		return match.Covers(rule.Spec.Match, owner, h.excludedNamespaces)
	})
}

func (h *admissionHandler) notExempted(ctx context.Context, r match.Resource, name string, rules []*policyv1alpha1.Rule) (
	[]*policyv1alpha1.Rule, error) {
	if !r.Namespaced {
		return rules, nil
	}
	var list policyv1alpha1.ExemptionList
	if err := h.reader.List(ctx, &list, client.InNamespace(r.Namespace)); err != nil {
		return nil, fmt.Errorf("listing the exemptions: %w", err)
	}
	now := h.now()
	return slices.DeleteFunc(rules, func(rule *policyv1alpha1.Rule) bool {
		return match.Exemption(list.Items, rule.Name, r, name, now) != nil
	}), nil
}
