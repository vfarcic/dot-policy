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

// Package audit judges the resources that exist in a cluster and reports violations
// in policy reports and in the status of the rules.
//
// Judging costs money, so audit remembers what it judged in the reports themselves
// and asks again only when something that affects the verdict changed. It never
// blocks anything.
package audit

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/discovery"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	policyv1alpha1 "github.com/vfarcic/dot-policy/api/v1alpha1"
	"github.com/vfarcic/dot-policy/internal/judge"
	"github.com/vfarcic/dot-policy/internal/match"
	"github.com/vfarcic/dot-policy/internal/metrics"
	"github.com/vfarcic/dot-policy/internal/served"
)

const (
	// maxUnwritable is the number of namespaces whose reports can't be written after
	// which an audit stops judging.
	maxUnwritable = 3
	// maxRecheck limits how long audit waits before it looks again for what is
	// missing in the cluster.
	maxRecheck = 5 * time.Minute
	// shutdownTime is what is left to save results when the manager stops.
	shutdownTime = 5 * time.Second
)

// Config is what users can set.
type Config struct {
	// Interval is the time between audits.
	Interval time.Duration
	// MaxJudgments limits the judgments of one audit. Each one is a request to the
	// decision model and, for low scores, one to the LLM.
	MaxJudgments int
	// Rate limits the judgments per second.
	Rate float64
	// Concurrency is the number of resources judged at the same time.
	Concurrency int
	// ExcludedNamespaces may contain wildcards.
	ExcludedNamespaces []string
}

// Register adds the flags, except for the excluded namespaces, which also affect
// admission.
func (c *Config) Register(flags *flag.FlagSet) {
	flags.DurationVar(&c.Interval, "audit-interval", time.Hour, "time between audits of the existing resources")
	flags.IntVar(&c.MaxJudgments, "audit-max-judgments", 1000,
		"limit on judgments per audit; what is left is judged by the next audits")
	flags.Float64Var(&c.Rate, "audit-rate", 5, "limit on judgments per second during an audit")
	flags.IntVar(&c.Concurrency, "audit-concurrency", 4, "resources judged at the same time during an audit")
}

// Validate checks the values.
func (c *Config) Validate() error {
	switch {
	case c.Interval < time.Minute:
		return errors.New("-audit-interval must be at least 1m")
	case c.MaxJudgments < 1:
		return errors.New("-audit-max-judgments must be at least 1")
	case !(c.Rate > 0): // also true for NaN
		return errors.New("-audit-rate must be above 0")
	case c.Concurrency < 1:
		return errors.New("-audit-concurrency must be at least 1")
	}
	return nil
}

// Auditor audits the cluster.
type Auditor struct {
	config    Config
	client    client.Client // must not cache what it reads
	rules     client.Reader // may cache; also for exemptions
	discovery discovery.DiscoveryInterface
	engine    *judge.Engine
	noEngine  string
	breaker   *breaker
	limiter   *rate.Limiter
	now       func() time.Time
}

// Options are the dependencies of an Auditor.
type Options struct {
	Config Config
	// Client reads resources and writes reports and the status of rules. It must not
	// have a cache, which would keep every resource in memory.
	Client client.Client
	// Rules reads the rules and the exemptions. It may have a cache.
	Rules     client.Reader
	Discovery discovery.DiscoveryInterface
	// Engine is nil if there are no judges. NoEngine then says why.
	Engine   *judge.Engine
	NoEngine string
}

// New returns an Auditor.
func New(o Options) (*Auditor, error) {
	if err := o.Config.Validate(); err != nil {
		return nil, err
	}
	return &Auditor{
		config: o.Config, client: o.Client, rules: o.Rules, discovery: o.Discovery, engine: o.Engine, noEngine: o.NoEngine,
		breaker: &breaker{interval: o.Config.Interval, failures: map[judge.Component]int{}},
		limiter: rate.NewLimiter(rate.Limit(o.Config.Rate), 1),
		now:     time.Now,
	}, nil
}

// errRulesChanged ends an audit early. What it judged so far is saved.
var errRulesChanged = errors.New("the rules changed")

// Run audits the cluster once and returns when to do it again. It must not run more
// than once at the same time.
func (a *Auditor) Run(ctx context.Context) (next time.Duration, err error) {
	started := a.now()
	result := metrics.AuditFailed
	defer func() { metrics.Audited(result, a.now().Sub(started)) }()

	rules, err := a.listRules(ctx)
	if err != nil {
		return 0, fmt.Errorf("listing the rules: %w", err)
	}
	if a.engine == nil {
		log.FromContext(ctx).Info("Can't audit: there are no judges", "reason", a.noEngine)
		return a.config.Interval, a.refuse(ctx, rules, policyv1alpha1.ReasonJudgesNotConfigured, a.noEngine)
	}
	exemptions, err := a.listExemptions(ctx)
	if err != nil {
		return 0, fmt.Errorf("listing the exemptions: %w", err)
	}
	kinds, err := served.Discover(a.discovery)
	if err != nil {
		return 0, fmt.Errorf("discovering the kinds: %w", err)
	}
	reports, problem, err := a.loadReports(ctx, kinds)
	if err != nil {
		return 0, fmt.Errorf("reading the policy reports: %w", err)
	}
	if problem != "" {
		log.FromContext(ctx).Info("Can't audit: results can't be stored", "reason", problem)
		return min(a.config.Interval, maxRecheck), a.refuse(ctx, rules, policyv1alpha1.ReasonReportsUnavailable, problem)
	}

	r := &run{
		Auditor: a, rules: rules, exemptions: exemptions, started: started, kinds: kinds, namespaces: reports,
		owners: &owners{client: a.client, kinds: kinds, known: map[schema.GroupResource]func() map[string]struct{}{}},
		kept:   map[schema.GroupResource]bool{}, unreadable: map[schema.GroupResource]string{},
		covered: map[string]int32{}, exempted: map[string]int32{}, pending: map[string]int32{},
	}
	err = r.everything(ctx)
	if errors.Is(err, errRulesChanged) || ctx.Err() != nil {
		result = metrics.AuditInterrupted
		saving, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTime)
		defer cancel()
		r.save(saving)
		// The change of the rules has already asked for the next audit.
		return a.config.Interval, nil
	}
	if err != nil {
		return 0, err
	}
	r.prune()
	r.save(ctx)
	if err := r.report(ctx); err != nil {
		return 0, fmt.Errorf("writing the status of the rules: %w", err)
	}
	result = metrics.AuditFinished
	log.FromContext(ctx).Info("Audit finished", "rules", len(rules), "judgments", r.judgments,
		"pending", r.pendingObjects, "unreadableKinds", len(r.unreadable)+len(kinds.Failed), "stopped", r.stopMessage)
	if r.stopReason == policyv1alpha1.ReasonJudgeFailing {
		return min(a.config.Interval, max(a.breaker.pause(a.now()), time.Second)), nil
	}
	return min(a.config.Interval, r.untilExpiry()), nil
}

// listExemptions returns the exemptions by namespace.
func (a *Auditor) listExemptions(ctx context.Context) (map[string][]policyv1alpha1.Exemption, error) {
	var list policyv1alpha1.ExemptionList
	if err := a.rules.List(ctx, &list); err != nil {
		return nil, err
	}
	exemptions := map[string][]policyv1alpha1.Exemption{}
	for _, exemption := range list.Items {
		exemptions[exemption.Namespace] = append(exemptions[exemption.Namespace], exemption)
	}
	return exemptions, nil
}

// untilExpiry returns the time until the next exemption ends, after which what it
// covers has to be judged.
func (r *run) untilExpiry() time.Duration {
	next, now := r.config.Interval, r.now()
	for _, exemptions := range r.exemptions {
		for i := range exemptions {
			if e := &exemptions[i]; e.Spec.ExpiresAt != nil && match.InEffect(e, r.started) {
				next = min(next, max(e.Spec.ExpiresAt.Sub(now), 0)+time.Second)
			}
		}
	}
	return max(next, minRetry)
}

// listRules returns the rules sorted by name.
func (a *Auditor) listRules(ctx context.Context) ([]*policyv1alpha1.Rule, error) {
	var list policyv1alpha1.RuleList
	if err := a.rules.List(ctx, &list); err != nil {
		return nil, err
	}
	var rules []*policyv1alpha1.Rule
	for i := range list.Items {
		if list.Items[i].DeletionTimestamp == nil {
			rules = append(rules, &list.Items[i])
		}
	}
	slices.SortFunc(rules, func(x, y *policyv1alpha1.Rule) int { return strings.Compare(x.Name, y.Name) })
	return rules, nil
}

// loadReports returns a problem if there is no place for results.
func (a *Auditor) loadReports(ctx context.Context, kinds served.Kinds) (map[string]*namespaceReports, string, error) {
	if err := kinds.Failed[reportVersion.Group]; err != nil {
		return nil, "", err
	}
	for _, name := range []string{"policyreports", "clusterpolicyreports"} {
		k, ok := kinds.Find(schema.GroupResource{Group: reportVersion.Group, Resource: name})
		if !ok || k.GVK.Version != reportVersion.Version {
			return nil, fmt.Sprintf("the CustomResourceDefinition %s.%s with the version %s isn't installed",
				name, reportVersion.Group, reportVersion.Version), nil
		}
	}
	reports, err := loadReports(ctx, a.client)
	if apierrors.IsForbidden(err) {
		return nil, "the policy reports can't be read: " + err.Error(), nil
	}
	return reports, "", err
}

// run is one audit.
type run struct {
	*Auditor
	rules []*policyv1alpha1.Rule
	// exemptions by namespace. started decides which have expired.
	exemptions map[string][]policyv1alpha1.Exemption
	started    time.Time
	kinds      served.Kinds
	owners     *owners

	mu         sync.Mutex
	namespaces map[string]*namespaceReports
	// kept are resources of which not every object could be looked at, so that
	// what is known about the others must stay.
	kept       map[schema.GroupResource]bool
	unreadable map[schema.GroupResource]string
	covered    map[string]int32 // by rule
	exempted   map[string]int32 // by rule
	pending    map[string]int32 // by rule

	pendingObjects int
	judgments      int
	unsaved        bool // judgments
	unwritable     int  // namespaces
	stopReason     string
	stopMessage    string
}

// everything looks at every object that a rule can cover.
func (r *run) everything(ctx context.Context) error {
	for _, k := range r.kinds.Kinds {
		if !slices.ContainsFunc(r.rules, func(rule *policyv1alpha1.Rule) bool { return r.coversKind(rule, k) }) {
			continue
		}
		list := &unstructured.UnstructuredList{}
		list.SetGroupVersionKind(k.GVK.GroupVersion().WithKind(k.GVK.Kind + "List"))
		err := eachPage(ctx, r.client, list, pageSize, func() error {
			r.page(ctx, k, list.Items)
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if r.unsaved {
				r.save(ctx)
			}
			return r.checkRules(ctx)
		})
		switch {
		case ctx.Err() != nil:
			return ctx.Err()
		case errors.Is(err, errRulesChanged):
			return err
		case apierrors.IsNotFound(err): // removed since discovery
		case err != nil:
			log.FromContext(ctx).Info("Could not read a kind that rules cover", "resource", k.Resource.String(), "error", err.Error())
			reason := "could not be listed"
			if apierrors.IsForbidden(err) {
				reason = "forbidden"
			}
			r.unreadable[k.Resource], r.kept[k.Resource] = reason, true
		}
	}
	return r.checkRules(ctx)
}

// checkRules returns errRulesChanged if this audit works with old rules. Going on
// would pay for answers nobody needs.
func (r *run) checkRules(ctx context.Context) error {
	current, err := r.listRules(ctx)
	if err != nil {
		return err
	}
	if !slices.EqualFunc(r.rules, current, func(x, y *policyv1alpha1.Rule) bool {
		return x.UID == y.UID && x.Generation == y.Generation
	}) {
		return errRulesChanged
	}
	return nil
}

func (r *run) page(ctx context.Context, k served.Kind, objects []unstructured.Unstructured) {
	slots := make(chan struct{}, r.config.Concurrency)
	var wg sync.WaitGroup
	for i := range objects {
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			if ctx.Err() == nil {
				r.object(ctx, k, &objects[i])
			}
		})
	}
	wg.Wait()
}

// covering returns the rules the object has to be judged against, and the exemptions
// that keep other rules from applying to it. It is the only place where audit decides
// what a rule applies to.
func (r *run) covering(ctx context.Context, k served.Kind, object *unstructured.Unstructured) ([]*policyv1alpha1.Rule, []exempted) {
	if match.IsRestored(k.Resource, object.GetName()) {
		return nil, nil
	}
	var rules []*policyv1alpha1.Rule
	var exemptions []exempted
	resource := k.In(object.GetNamespace())
	ownerResource, reference, created := match.OwnerOf(k.Resource, object)
	for _, rule := range r.rules {
		if !match.Covers(rule.Spec.Match, resource, r.config.ExcludedNamespaces) {
			continue
		}
		// The owner is judged instead, by this rule.
		if created && match.Covers(rule.Spec.Match, match.Resource{
			Group: ownerResource.Group, Resource: ownerResource.Resource, Namespaced: true, Namespace: object.GetNamespace(),
		}, r.config.ExcludedNamespaces) && r.owners.exists(ctx, ownerResource, object.GetNamespace(), reference) {
			continue
		}
		if e := match.Exemption(r.exemptions[object.GetNamespace()], rule.Name, resource, object.GetName(), r.started); e != nil {
			exemptions = append(exemptions, exempted{rule, e})
			continue
		}
		rules = append(rules, rule)
	}
	return rules, exemptions
}

// object judges an object unless the answer is known.
func (r *run) object(ctx context.Context, k served.Kind, object *unstructured.Unstructured) {
	rules, exemptions := r.covering(ctx, k, object)
	if len(exemptions) > 0 {
		r.exempt(k, object, exemptions)
	}
	if len(rules) == 0 {
		return
	}
	input := judge.Input{Object: object.Object, HasStatusSubresource: k.HasStatus}
	for _, rule := range rules {
		input.Rules = append(input.Rules, judge.RuleFrom(rule))
	}
	prepared, err := r.engine.Prepare(ctx, input)
	if ctx.Err() != nil {
		return
	}
	s := &subject{run: r, kind: k, object: object, rules: rules, reports: r.reportsOf(object.GetNamespace())}
	r.count(r.covered, rules)
	if err != nil { // only for an object or a rule that the API server shouldn't have accepted
		s.failed(judge.Failure{Component: judge.ComponentEngine, Reason: judge.ReasonInternal, Message: err.Error()})
		return
	}
	full, ok := prepared.Fingerprint()
	if !ok {
		s.unsendable(prepared.Judge(ctx)) // asks nobody
		return
	}
	s.fingerprint = shorten(full)
	if s.known() {
		return
	}
	if !r.allowed(ctx, s.reports) {
		s.postpone()
		return
	}
	if r.limiter.Wait(ctx) != nil {
		return
	}
	// A judge may have failed while this one waited. The limit doesn't matter any
	// more: this judgment is already counted.
	if !r.stillAllowed() && r.stoppedBecause() != policyv1alpha1.ReasonLimitReached {
		s.postpone()
		return
	}
	result := prepared.Judge(ctx)
	if ctx.Err() != nil {
		return // it has no answer because the manager stops
	}
	metrics.Judged(result.Verdicts)
	r.breaker.observe(result.Verdicts, r.now())
	s.judged(result)
}

// exempted is a rule that an exemption keeps from being applied to an object.
type exempted struct {
	rule      *policyv1alpha1.Rule
	exemption *policyv1alpha1.Exemption
}

// exempt reports the rules that weren't applied.
func (r *run) exempt(k served.Kind, object *unstructured.Unstructured, exemptions []exempted) {
	reports := r.reportsOf(object.GetNamespace())
	r.mu.Lock()
	defer r.mu.Unlock()
	key := objectKey{k.Resource, object.GetName()}
	previous := reports.skipped[key]
	current := &skippedObject{
		apiVersion: object.GetAPIVersion(), kind: object.GetKind(), uid: string(object.GetUID()), seen: true,
	}
	for _, e := range exemptions {
		r.covered[e.rule.Name]++
		r.exempted[e.rule.Name]++
		s := skip{
			rule: e.rule.Name, severity: e.rule.Spec.Severity, mode: e.rule.Spec.Mode, exemption: e.exemption.Name,
			message: "Exempted: " + e.exemption.Spec.Reason, seconds: r.now().Unix(),
		}
		if e.exemption.Spec.ExpiresAt != nil {
			s.expires = e.exemption.Spec.ExpiresAt.UTC().Format(time.RFC3339)
		}
		if previous != nil {
			for _, p := range previous.rules {
				if p.rule == s.rule && p.exemption == s.exemption {
					s.seconds = p.seconds // since when it has been exempted
				}
			}
		}
		current.rules = append(current.rules, s)
	}
	reports.skipped[key] = current
}

func (r *run) reportsOf(namespace string) *namespaceReports {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := r.namespaces[namespace]
	if n == nil {
		n = newNamespaceReports(namespace)
		r.namespaces[namespace] = n
	}
	return n
}

func (r *run) count(counts map[string]int32, rules []*policyv1alpha1.Rule) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, rule := range rules {
		counts[rule.Name]++
	}
}

// allowed reports whether one more object may be judged now, and counts it.
func (r *run) allowed(ctx context.Context, n *namespaceReports) bool {
	if !r.stillAllowed() || !r.reserve(ctx, n) {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stopReason != "" {
		return false
	}
	if r.judgments >= r.config.MaxJudgments {
		r.stop(policyv1alpha1.ReasonLimitReached,
			fmt.Sprintf("the limit of %d judgments per audit was reached, the next audits go on", r.config.MaxJudgments))
		return false
	}
	r.judgments++
	r.unsaved = true
	return true
}

// stillAllowed is false once the audit has stopped judging.
func (r *run) stillAllowed() bool {
	message := r.breaker.open(r.now())
	r.mu.Lock()
	defer r.mu.Unlock()
	if message != "" && (r.stopReason == "" || r.stopReason == policyv1alpha1.ReasonLimitReached) {
		r.stop(policyv1alpha1.ReasonJudgeFailing, message)
	}
	return r.stopReason == ""
}

func (r *run) stoppedBecause() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.stopReason
}

// stop ends judging, not the audit: it still notices what disappeared. The caller
// holds mu.
func (r *run) stop(reason, message string) { r.stopReason, r.stopMessage = reason, message }

// reserve creates the namespace's first report before anything is judged for it, so
// that nothing is paid for that can't be stored.
func (r *run) reserve(ctx context.Context, n *namespaceReports) bool {
	r.mu.Lock()
	unwritable := n.unwritable
	r.mu.Unlock()
	if unwritable {
		return false
	}
	n.reserving.Lock()
	defer n.reserving.Unlock()
	if n.exists() {
		return true
	}
	if err := n.save(ctx, r.client, []*policyReport{emptyReport(n.name, 0)}); err != nil {
		r.notSaved(ctx, n, err)
		return false
	}
	return true
}

// save writes the reports that changed. A namespace whose reports can't be written
// doesn't keep the others from being saved.
func (r *run) save(ctx context.Context) {
	r.mu.Lock()
	r.unsaved = false
	namespaces := make([]*namespaceReports, 0, len(r.namespaces))
	for _, n := range r.namespaces {
		namespaces = append(namespaces, n)
	}
	r.mu.Unlock()
	for _, n := range namespaces {
		// Nothing is judged while this runs, so contents doesn't change.
		reports, err := n.reports(n.name)
		if err == nil {
			err = n.save(ctx, r.client, reports)
		}
		if err != nil {
			r.notSaved(ctx, n, err)
		}
	}
}

func (r *run) notSaved(ctx context.Context, n *namespaceReports, err error) {
	if ctx.Err() != nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if n.unwritable {
		return
	}
	n.unwritable = true
	if namespaceIsGone(err) {
		return
	}
	log.FromContext(ctx).Error(err, "Could not write a policy report", "namespace", n.name)
	if r.unwritable++; r.unwritable >= maxUnwritable || apierrors.IsForbidden(err) {
		r.stop(policyv1alpha1.ReasonReportsUnavailable, "the policy reports can't be written: "+err.Error())
	}
}

// prune forgets objects that don't exist any more or that no rule covers. What is
// known about kinds that couldn't be read stays.
func (r *run) prune() {
	for _, n := range r.namespaces {
		for key, record := range n.findings {
			if record.seen {
				continue
			}
			if r.keep(key.resource) {
				record.findings = slices.DeleteFunc(record.findings, func(f finding) bool {
					return !slices.ContainsFunc(r.rules, func(rule *policyv1alpha1.Rule) bool {
						return rule.Name == f.rule && match.Covers(rule.Spec.Match, match.Resource{
							Group: key.resource.Group, Resource: key.resource.Resource, Namespaced: n.name != "", Namespace: n.name,
						}, r.config.ExcludedNamespaces)
					})
				})
			} else {
				record.findings = nil
			}
			if len(record.findings) == 0 {
				delete(n.findings, key)
			}
		}
		for key, object := range n.skipped {
			if !object.seen && !r.keep(key.resource) {
				delete(n.skipped, key)
			}
		}
		for resource, objects := range n.compliant {
			for f, object := range objects {
				if !object.seen && !r.keep(resource) {
					delete(objects, f)
				}
			}
		}
	}
}

func (r *run) keep(resource schema.GroupResource) bool {
	return r.kept[resource] || r.kinds.Failed[resource.Group] != nil
}
