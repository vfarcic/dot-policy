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
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	admissionv1 "k8s.io/api/admission/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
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
	// maxWait is how long a request waits for its author's share. It is longer than a
	// judge that doesn't answer keeps its slot, so that a request that waits knows why.
	maxWait = 20 * time.Second
	// patience is how long it waits if it is clear that the judges are the reason.
	patience = 10 * time.Second
	// readTime is how long the API server may take to send a request.
	readTime = 10 * time.Second
	// spareTime is what a request may lose before the judges have less than their normal
	// time.
	spareTime = 2 * time.Second

	updateOperation = admissionv1.Update
)

// decision is the answer to a request.
type decision struct {
	allowed bool
	// reason is for logs and metrics.
	reason metrics.AdmissionReason
	code   int32 // if it is denied
	// retryAfter tells clients to try again by themselves, after so many seconds. client-go
	// does it up to ten times.
	retryAfter int32
	message    string
	warnings   []string
	rules      []string // that weren't followed or couldn't be judged
}

func admit(reason metrics.AdmissionReason) decision { return decision{allowed: true, reason: reason} }

// admissionHandler answers admission requests.
type admissionHandler struct {
	reader             client.Reader // has a cache
	engine             *judge.Engine // nil if there are no judges
	noEngine           string        // says why
	kinds              *kindCache
	limits             *limiter
	work, held         *pool
	joint              joint
	maxWait, patience  time.Duration
	excludedNamespaces []string
	ownNamespace       string
	// unjudged is called with the rules that something was admitted without.
	unjudged func([]*policyv1alpha1.Rule)
	now      func() time.Time
	log      logr.Logger
}

// newHandler sets what doesn't depend on the cluster.
func newHandler(users, serviceAccounts Limits, log logr.Logger) *admissionHandler {
	return &admissionHandler{
		limits: newLimiter(users, serviceAccounts),
		// One user can use the memory for the biggest manifest there is.
		work: newPool(workMemory, workMemory/2), held: newPool(heldMemory, heldMemory/4),
		maxWait: maxWait, patience: patience, now: time.Now, log: log,
	}
}

// needed is the time that a judgment may take.
func (h *admissionHandler) needed() time.Duration {
	most := timeout - answerTime - spareTime
	if h.engine == nil {
		return most
	}
	return min(h.engine.Timeout(), most)
}

// ServeHTTP answers with an HTTP error only if dot-policy fails for a reason that has
// nothing to do with the manifest. The API server then does what the webhook
// configuration says for the case that dot-policy is down, which can be to admit.
func (h *admissionHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	limit := budget(r)
	ctx, cancel := context.WithTimeout(r.Context(), limit)
	defer cancel()
	// Memory is reserved while a request is read.
	connection := http.NewResponseController(w)
	_ = connection.SetReadDeadline(started.Add(limit)) // not supported in some tests

	request, err := readRequest(r.Body, r.ContentLength)
	request.body.ended = ctx.Err
	var d decision
	switch {
	case err == nil:
		s := &submission{
			admissionHandler: h, request: request, started: started, shortTimeout: limit < h.needed(),
			readLimit: func() { _ = connection.SetReadDeadline(time.Now().Add(readTime)) },
			readDone:  func() { _ = connection.SetReadDeadline(time.Time{}) },
		}
		d, err = s.review(ctx)
	case request.UID != "":
		d, err = unreadable(err), nil
	}
	if err != nil {
		h.log.Error(err, "Could not answer an admission request")
		metrics.Admission(false, metrics.AdmissionError, time.Since(started))
		status := http.StatusInternalServerError
		if request.UID == "" {
			status = http.StatusBadRequest
		}
		http.Error(w, "dot-policy could not answer the admission request", status)
		return
	}
	_ = connection.SetReadDeadline(time.Now().Add(readTime))
	request.skip()
	_ = connection.SetReadDeadline(time.Time{})
	h.respond(w, r, started, request, d)
}

func (h *admissionHandler) respond(w http.ResponseWriter, r *http.Request, started time.Time, request *incoming, d decision) {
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
		if d.retryAfter > 0 {
			response.Result.Details = &metav1.StatusDetails{RetryAfterSeconds: d.retryAfter}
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
	case http.StatusGatewayTimeout:
		return metav1.StatusReasonTimeout
	case http.StatusInternalServerError:
		return metav1.StatusReasonInternalError
	}
	return metav1.StatusReasonForbidden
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
func (h *admissionHandler) record(request *incoming, d decision) {
	log := h.log.WithValues("reason", d.reason, "operation", request.Operation, "group", request.Resource.Group,
		"resource", request.Resource.Resource, "subresource", request.SubResource, "namespace", request.Namespace,
		"name", request.Name, "rules", d.rules, "dryRun", isDryRun(request))
	switch {
	case !d.allowed:
		log.Info("Denied")
	case d.reason == metrics.AdmissionUnjudged || d.reason == metrics.AdmissionFlagged || d.reason == metrics.AdmissionExempted:
		log.Info("Admitted without judging")
	default:
		log.V(1).Info("Admitted")
	}
}

func isDryRun(request *incoming) bool {
	return request.DryRun != nil && *request.DryRun
}

// review decides about a request, as far as possible without reading the objects. An
// error means that dot-policy failed, and that the manifest can't be the reason.
func (s *submission) review(ctx context.Context) (d decision, err error) {
	covered := false
	defer func() {
		if p := recover(); p != nil {
			// The value could quote the manifest.
			err = fmt.Errorf("panic (%T)\n%s", p, debug.Stack())
			if covered { // the manifest may have caused it
				s.log.Error(err, "Denied a manifest because of a mistake in dot-policy")
				d, err = internalError(), nil
			}
		}
	}()
	request := &s.request.AdmissionRequest
	if request.Operation != admissionv1.Create && request.Operation != updateOperation {
		return admit(metrics.AdmissionNotCovered), nil
	}
	s.resource, s.hasStatus = s.admissionHandler.resource(ctx, request)
	s.name = request.Name
	if s.rules, err = s.enforced(ctx, s.resource); err != nil {
		return decision{}, err
	}
	if len(s.rules) == 0 || isOwnCRD(s.resource, s.name) {
		return admit(metrics.AdmissionNotCovered), nil
	}
	covered = true
	// Of what Kubernetes itself writes, only what it creates for others matters.
	if username := request.UserInfo.Username; match.IsKubernetes(username) && (username == match.APIServer ||
		request.Operation != admissionv1.Create || match.IsCreatedWithoutOwner(groupResource(s.resource), s.name)) {
		return admit(metrics.AdmissionKubernetes), nil
	}
	if s.name != "" {
		if s.rules, err = s.notExempted(ctx, s.resource, s.name, s.rules); err != nil {
			return decision{}, err
		}
		if len(s.rules) == 0 {
			return admit(metrics.AdmissionExempted), nil
		}
	}
	return s.run(ctx)
}

func groupResource(r match.Resource) schema.GroupResource {
	return schema.GroupResource{Group: r.Group, Resource: r.Resource}
}

// resource returns what the request acts on, and whether the resource has the status
// subresource.
func (h *admissionHandler) resource(ctx context.Context, request *admissionv1.AdmissionRequest) (match.Resource, bool) {
	r := match.Resource{
		Group: request.Resource.Group, Resource: request.Resource.Resource, Subresource: request.SubResource,
		Namespace: request.Namespace,
	}
	gvk := schema.GroupVersionKind{Group: request.Kind.Group, Version: request.Kind.Version, Kind: request.Kind.Kind}
	kind, ok := h.kinds.find(ctx, gvk, schema.GroupResource{Group: r.Group, Resource: r.Resource})
	if !ok {
		// Its scope still shows: only requests for Namespaces have a namespace without
		// being in one. The status counts as something users wrote.
		r.Namespaced = r.Namespace != "" && (r.Group != "" || r.Resource != "namespaces")
		return r, false
	}
	r.Namespaced = kind.Namespaced
	return r, kind.HasStatus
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
