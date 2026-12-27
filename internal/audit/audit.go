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
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	policyv1alpha1 "github.com/vfarcic/dot-policy/api/v1alpha1"
	"github.com/vfarcic/dot-policy/internal/judge"
	"github.com/vfarcic/dot-policy/internal/match"
	"github.com/vfarcic/dot-policy/internal/metrics"
	"github.com/vfarcic/dot-policy/internal/served"
)

const (
	// maxRecheck limits how long audit waits before it looks again for what is
	// missing in the cluster.
	maxRecheck = 5 * time.Minute
	// shutdownTime is what is left to save results when the manager stops.
	shutdownTime = 5 * time.Second
	// saveInterval is how often results are saved while an audit judges.
	saveInterval = 30 * time.Second
	// paidInAdvance is how many judgments are counted at a time, before they happen. A
	// crash wastes up to that many.
	paidInAdvance = 50
)

// Config is what users can set.
type Config struct {
	// Interval is the time between audits.
	Interval time.Duration
	// MaxJudgments limits the judgments of one audit. Each one is a request to the
	// decision model and, for low scores, one to the LLM. When judges fail, it can be
	// two and four.
	MaxJudgments int
	// MaxPerDay limits the judgments of all audits in a window of 24 hours that starts with
	// the first judgment, whatever starts the audits.
	MaxPerDay int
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
	flags.IntVar(&c.MaxPerDay, "audit-max-judgments-per-day", 5000,
		"limit on judgments of all audits in a window of 24 hours from the first one; changes of rules and restarts don't reset it")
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
	case c.MaxPerDay < 1:
		return errors.New("-audit-max-judgments-per-day must be at least 1")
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
	lister    lister
	rules     client.Reader // may cache; also for exemptions
	discovery discovery.DiscoveryInterface
	engine    *judge.Engine
	noEngine  string
	state     *State
	breaker   *breaker
	limiter   *rate.Limiter
	waiting   waiting
	shares    shares
	followUps followUps
	random    func() uint32
	now       func() time.Time
}

// Options are the dependencies of an Auditor.
type Options struct {
	Config Config
	// Client writes reports and the status of rules. It must not have a cache.
	Client client.Client
	// API is for reading the resources to audit.
	API *rest.Config
	// Rules reads the rules and the exemptions. It may have a cache.
	Rules     client.Reader
	Discovery discovery.DiscoveryInterface
	State     *State
	// Engine is nil if there are no judges. NoEngine then says why.
	Engine   *judge.Engine
	NoEngine string
}

// New returns an Auditor.
func New(o Options) (*Auditor, error) {
	if err := o.Config.Validate(); err != nil {
		return nil, err
	}
	l, err := newLister(o.API)
	if err != nil {
		return nil, err
	}
	return &Auditor{
		config: o.Config, client: o.Client, lister: l, rules: o.Rules, discovery: o.Discovery,
		engine: o.Engine, noEngine: o.NoEngine, state: o.State,
		breaker: newBreaker(o.Config.Interval),
		limiter: rate.NewLimiter(rate.Limit(o.Config.Rate), 1),
		waiting: waiting{},
		random:  rand.Uint32,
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
	defer func() { metrics.Audited(result, a.now(), a.now().Sub(started)) }()

	rules, err := a.listRules(ctx)
	if err != nil {
		return 0, fmt.Errorf("listing the rules: %w", err)
	}
	if a.engine == nil {
		log.FromContext(ctx).Info("Can't audit: there are no judges", "reason", a.noEngine)
		return a.config.Interval, a.refuse(ctx, rules, policyv1alpha1.ReasonJudgesNotConfigured, a.noEngine)
	}
	a.breaker.forget(started)
	a.begin(ctx, rules, started)
	next, result, err = a.audit(ctx, rules, started)
	if ctx.Err() != nil {
		return a.config.Interval, nil // the manager stops
	}
	if err != nil {
		// Otherwise the status would still show what the last audit found.
		return 0, errors.Join(err, a.refuse(ctx, rules, policyv1alpha1.ReasonAuditFailed, err.Error()))
	}
	return next, nil
}

func (a *Auditor) audit(ctx context.Context, rules []*policyv1alpha1.Rule, started time.Time) (
	next time.Duration, result metrics.AuditResult, err error) {
	result = metrics.AuditFailed
	key, err := a.state.key(ctx)
	if err != nil {
		return 0, result, err
	}
	exemptions, err := a.listExemptions(ctx)
	if err != nil {
		return 0, result, fmt.Errorf("listing the exemptions: %w", err)
	}
	index := match.NewExemptions(exemptions)
	kinds, err := served.Discover(a.discovery)
	if err != nil {
		return 0, result, fmt.Errorf("discovering the kinds: %w", err)
	}
	reports, problem, err := a.loadReports(ctx, kinds, seals{key})
	if err != nil {
		return 0, result, fmt.Errorf("reading the policy reports: %w", err)
	}
	if problem != "" {
		log.FromContext(ctx).Info("Can't audit: results can't be stored", "reason", problem)
		return min(a.config.Interval, maxRecheck), result, a.refuse(ctx, rules, policyv1alpha1.ReasonReportsUnavailable, problem)
	}

	r := &run{
		Auditor: a, seals: seals{key}, rules: rules, exemptions: index, started: started, kinds: kinds, namespaces: reports,
		firstExpiry: firstExpiry(exemptions, started),
		owners:      newOwners(a.lister, kinds),
		queue:       queue{limit: a.config.MaxJudgments, random: a.random}, waiting: waiting{},
		kept: map[schema.GroupResource]bool{}, keptMarks: map[marksOf]bool{}, unlisted: map[string]int32{}, unreadable: map[schema.GroupResource]string{},
		unlistedExempt: map[string]int32{}, skipTexts: map[*policyv1alpha1.Exemption]skipTexts{},
		covered: map[string]int32{}, exempted: map[string]int32{}, pending: map[string]int32{},
	}
	if err := r.scanAndJudge(ctx); err != nil {
		// What was paid for is kept, whatever happened.
		saving, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTime)
		defer cancel()
		r.save(saving, false)
		if errors.Is(err, errRulesChanged) || ctx.Err() != nil {
			// The change of the rules has already asked for the next audit.
			return a.config.Interval, metrics.AuditInterrupted, nil
		}
		return 0, result, err
	}
	r.prune()
	r.save(ctx, true)
	if err := r.report(ctx); err != nil {
		return 0, result, fmt.Errorf("writing the status of the rules: %w", err)
	}
	log.FromContext(ctx).Info("Audit finished", "rules", len(rules), "judgments", r.judgments,
		"pending", r.pendingObjects, "unreadableKinds", len(r.unreadable)+len(kinds.Failed), "stopped", r.stopMessage)
	next = r.untilExpiry()
	if r.stopReason == policyv1alpha1.ReasonJudgeFailing {
		if next = a.breaker.remaining(a.now()); next == 0 { // only namespaces are paused
			next = max(r.heldUntil.Sub(a.now()), followUpTime)
		}
		next = max(next, time.Second)
	}
	return min(a.config.Interval, next), metrics.AuditFinished, nil
}

// listExemptions returns all exemptions. They share their content with the cache, or else
// they would be in memory twice, so they must not be changed.
func (a *Auditor) listExemptions(ctx context.Context) ([]policyv1alpha1.Exemption, error) {
	var list policyv1alpha1.ExemptionList
	err := a.rules.List(ctx, &list, client.UnsafeDisableDeepCopy)
	return list.Items, err
}

// firstExpiry returns when the next exemption ends, or the zero time.
func firstExpiry(exemptions []policyv1alpha1.Exemption, now time.Time) (first time.Time) {
	for i := range exemptions {
		e := &exemptions[i]
		if e.Spec.ExpiresAt != nil && match.InEffect(e, now) && (first.IsZero() || e.Spec.ExpiresAt.Time.Before(first)) {
			first = e.Spec.ExpiresAt.Time
		}
	}
	return first
}

// untilExpiry returns the time until the next exemption ends, after which what it
// covers has to be judged.
func (r *run) untilExpiry() time.Duration {
	next := r.config.Interval
	if !r.firstExpiry.IsZero() {
		next = min(next, max(r.firstExpiry.Sub(r.now()), 0)+time.Second)
	}
	return max(next, followUpTime) // whoever creates exemptions doesn't cause audits all the time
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
func (a *Auditor) loadReports(ctx context.Context, kinds served.Kinds, s seals) (map[string]*namespaceReports, string, error) {
	if err := kinds.Failed[reportVersion.Group]; err != nil {
		return nil, "", err
	}
	for _, name := range []string{namespacedReports, clusterReports} {
		k, ok := kinds.Find(schema.GroupResource{Group: reportVersion.Group, Resource: name})
		if !ok || k.GVK.Version != reportVersion.Version {
			return nil, fmt.Sprintf("the CustomResourceDefinition %s.%s with the version %s isn't installed",
				name, reportVersion.Group, reportVersion.Version), nil
		}
	}
	reports, err := loadReports(ctx, a.lister, s)
	if apierrors.IsForbidden(err) {
		return nil, "the policy reports can't be read: " + err.Error(), nil
	}
	return reports, "", err
}

// run is one audit. It first looks at every object, one after the other, and then judges
// those that need it. Only what mu guards is used by the judgments, which run at the
// same time.
type run struct {
	*Auditor
	seals seals
	rules []*policyv1alpha1.Rule
	// started decides which exemptions have expired.
	exemptions  match.Exemptions
	started     time.Time
	firstExpiry time.Time // of the exemptions
	kinds       served.Kinds
	owners      *owners
	queue       queue
	unreadable  map[schema.GroupResource]string

	mu         sync.Mutex
	namespaces map[string]*namespaceReports
	waiting    waiting
	// kept are resources of which not every object could be looked at, so that
	// what is known about the others must stay.
	kept map[schema.GroupResource]bool
	// keptMarks are marks that stay although no object was seen to have them.
	keptMarks      map[marksOf]bool
	unsent         int              // results about objects that can't be sent to the judges
	unlisted       map[string]int32 // by rule: those that there was no room for
	exempt         int              // results about exempted objects
	unlistedExempt map[string]int32 // by rule: those that there was no room for
	skipTexts      map[*policyv1alpha1.Exemption]skipTexts
	covered        map[string]int32 // by rule
	exempted       map[string]int32 // by rule
	pending        map[string]int32 // by rule
	pendingObjects int

	judgments   int
	usage       usage // of the daily limit, including what is paid
	paid        int   // of the daily limit, but not used yet
	stopReason  string
	stopMessage string
	// What keeps only some namespaces from being judged, and until when it does at least.
	heldReason  string
	heldMessage string
	heldUntil   time.Time
}

func (r *run) scanAndJudge(ctx context.Context) error {
	if err := r.scan(ctx); err != nil {
		maps.Copy(r.Auditor.waiting, r.waiting) // the rest is still as it was
		return err
	}
	r.Auditor.waiting = r.waiting
	return r.judge(ctx)
}

// scan looks at every object that a rule can cover.
func (r *run) scan(ctx context.Context) error {
	for _, k := range r.kinds.Kinds {
		if !slices.ContainsFunc(r.rules, func(rule *policyv1alpha1.Rule) bool { return r.coversKind(rule, k) }) {
			continue
		}
		err := r.lister.eachPage(ctx, kindPath(k, ""), func(page []json.RawMessage) error {
			for i, raw := range page {
				page[i] = nil
				object, err := decode(k, raw)
				if err != nil {
					return err
				}
				if s, prepared := r.look(ctx, k, object); prepared != nil {
					s.postpone()
					r.queue.add(candidate{
						kind: k, namespace: object.GetNamespace(), name: object.GetName(), id: s.id, since: s.wait(), tally: s.tally,
					})
				}
				if ctx.Err() != nil {
					return ctx.Err()
				}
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

// judge asks the judges about the objects in the queue until a limit is reached.
func (r *run) judge(ctx context.Context) error {
	if len(r.queue.items) > 0 && !r.readUsage(ctx) {
		return nil
	}
	defer r.giveBack(ctx)
	slots := make(chan struct{}, r.config.Concurrency)
	var judging sync.WaitGroup
	defer judging.Wait()
	saved := r.now()
	for _, c := range r.queue.fair() {
		if r.now().Sub(saved) >= saveInterval {
			r.save(ctx, false)
			saved = r.now()
		}
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			return ctx.Err()
		}
		if err := r.checkRules(ctx); err != nil {
			return err
		}
		ask, next := r.next(ctx, c)
		if ask != nil {
			judging.Go(func() {
				defer func() { <-slots }()
				ask()
			})
			continue
		}
		<-slots
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !next {
			return nil
		}
	}
	if r.stopReason == "" && r.heldReason != "" {
		r.stop(r.heldReason, r.heldMessage)
	}
	return nil
}

// next returns what judges a candidate, or nothing if it isn't possible or necessary.
// next is false if no other can be judged either.
func (r *run) next(ctx context.Context, c candidate) (ask func(), next bool) {
	if r.stopped() {
		return nil, false
	}
	if r.held(c.namespace) {
		return nil, true
	}
	if !r.reserve(ctx, r.reportsOf(c.namespace)) {
		return nil, r.stopReason == ""
	}
	// It may have changed while it waited, and the manifest wasn't kept.
	object, err := r.lister.one(ctx, c.kind, c.namespace, c.name)
	if err != nil {
		log.FromContext(ctx).Info("Could not read an object to judge", "resource", c.kind.Resource.String(),
			"namespace", c.namespace, "name", c.name, "error", err.Error())
		return nil, true // it is still pending
	}
	r.mu.Lock()
	r.countPending(c.tally, -1)
	r.count(c.tally, -1)
	r.unlook(c)
	r.mu.Unlock()
	if object == nil {
		r.forget(c)
		return nil, true
	}
	s, prepared := r.look(ctx, c.kind, object)
	if prepared == nil {
		return nil, true
	}
	if !prepared.Free() {
		if r.limiter.Wait(ctx) != nil {
			return nil, false
		}
		// A judge may have failed while this one waited.
		if r.held(c.namespace) {
			s.postpone()
			return nil, true
		}
		if r.stopped() || !r.pay(ctx, c.namespace) {
			s.postpone()
			return nil, false
		}
	}
	return func() {
		result := prepared.Judge(ctx)
		if ctx.Err() != nil {
			return // it has no answer because the manager stops
		}
		metrics.Judged(result.Verdicts)
		r.breaker.observe(c.namespace, result.Verdicts, r.now())
		s.judged(result)
	}, true
}

// unlook takes back the results about exemptions, because the object is looked at again.
// They stay until then, for the time in them. The caller holds mu.
func (r *run) unlook(c candidate) {
	n := r.namespaces[c.namespace]
	if o := n.skipped[objectKey{c.kind.Resource, c.name}]; o != nil && o.seen {
		o.seen = false
		n.exempt -= len(o.rules)
		r.exempt -= len(o.rules)
	}
}

// forget removes an object that doesn't exist any more.
func (r *run) forget(c candidate) {
	n, key := r.reportsOf(c.namespace), objectKey{c.kind.Resource, c.name}
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.waiting, c.id)
	delete(n.findings, key)
	delete(n.skipped, key)
	n.dirty = true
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

// covering returns the rules the object has to be judged against, and the exemptions
// that keep other rules from applying to it. It is the only place where audit decides
// what a rule applies to.
func (r *run) covering(ctx context.Context, k served.Kind, object *unstructured.Unstructured) ([]*policyv1alpha1.Rule, []exempted) {
	if match.IsRestored(k.Resource, object.GetName()) {
		return nil, nil
	}
	var rules []*policyv1alpha1.Rule
	resource := k.In(object.GetNamespace())
	ownerResource, reference, created := match.OwnerOf(k.Resource, object)
	for _, rule := range r.rules {
		if !match.Covers(rule.Spec.Match, resource, r.config.ExcludedNamespaces) {
			continue
		}
		// The owner is judged instead, by this rule.
		if created && match.Covers(rule.Spec.Match, match.Resource{
			Group: ownerResource.Group, Resource: ownerResource.Resource, Namespaced: true, Namespace: object.GetNamespace(),
		}, r.config.ExcludedNamespaces) && r.owners.describes(ctx, ownerResource, reference, k.Resource, object) {
			continue
		}
		rules = append(rules, rule)
	}
	found := r.exemptions.Find(rules, resource, object.GetName(), r.started)
	if len(found) == 0 {
		return rules, nil
	}
	var exemptions []exempted
	rules = slices.DeleteFunc(rules, func(rule *policyv1alpha1.Rule) bool {
		e := found[rule.Name]
		if e != nil {
			exemptions = append(exemptions, exempted{rule, e})
		}
		return e != nil
	})
	return rules, exemptions
}

// exempted is a rule that an exemption keeps from being applied to an object.
type exempted struct {
	rule      *policyv1alpha1.Rule
	exemption *policyv1alpha1.Exemption
}

func (r *run) reportsOf(namespace string) *namespaceReports {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := r.namespaces[namespace]
	if n == nil {
		n = newNamespaceReports(r.seals, namespace)
		r.namespaces[namespace] = n
	}
	return n
}

// stopped reports whether the audit has stopped judging.
func (r *run) stopped() bool {
	if message := r.breaker.open(r.now()); message != "" && r.stopReason == "" {
		r.stop(policyv1alpha1.ReasonJudgeFailing, message)
	}
	return r.stopReason != ""
}

// stop ends judging, not the audit.
func (r *run) stop(reason, message string) { r.stopReason, r.stopMessage = reason, message }

// held reports whether nothing in the namespace can be judged now, although the others
// go on.
func (r *run) held(namespace string) bool {
	if until, message := r.breaker.openFor(namespace, r.now()); message != "" {
		if r.heldReason != policyv1alpha1.ReasonJudgeFailing || until.Before(r.heldUntil) {
			r.heldReason, r.heldUntil = policyv1alpha1.ReasonJudgeFailing, until
			r.heldMessage = "in some namespaces, " + message
		}
		return true
	}
	if !r.shares.allows(namespace, r.usage, r.usage.Judgments-r.paid, r.config.MaxPerDay, r.now()) {
		if r.heldReason == "" {
			r.heldReason = policyv1alpha1.ReasonDailyLimitReached
			r.heldMessage = fmt.Sprintf("what is left of the limit of %d judgments per day is kept for namespaces that have used little of it, "+
				"and becomes free for the others until %s", r.config.MaxPerDay, r.usage.ends().UTC().Format(time.RFC3339))
		}
		return true
	}
	return false
}

// readUsage finds out how much of the daily limit was used, or stops judging.
func (r *run) readUsage(ctx context.Context) bool {
	used, err := r.state.giveBack(ctx, 0, r.now())
	if err != nil {
		r.stopUncounted(ctx, err)
		return false
	}
	r.usage = used
	return true
}

// stopUncounted stops judging, because without a count there would be no limit.
func (r *run) stopUncounted(ctx context.Context, err error) {
	log.FromContext(ctx).Error(err, "Could not count judgments, so nothing is judged")
	r.stop(policyv1alpha1.ReasonAuditFailed, "judgments can't be counted: "+err.Error())
}

// pay counts a judgment, unless a limit is reached.
func (r *run) pay(ctx context.Context, namespace string) bool {
	left := r.config.MaxJudgments - r.judgments
	if left <= 0 {
		r.stop(policyv1alpha1.ReasonLimitReached,
			fmt.Sprintf("the limit of %d judgments per audit was reached, the next audits go on", r.config.MaxJudgments))
		return false
	}
	if r.paid == 0 {
		granted, used, err := r.state.take(ctx, min(left, paidInAdvance), r.config.MaxPerDay, r.now())
		if err != nil {
			r.stopUncounted(ctx, err)
			return false
		}
		r.usage = used
		if metrics.DailyJudgments(used.Judgments, r.config.MaxPerDay); granted == 0 {
			r.stop(policyv1alpha1.ReasonDailyLimitReached, fmt.Sprintf(
				"the limit of %d judgments per day was reached, audits go on after %s", r.config.MaxPerDay, used.ends().UTC().Format(time.RFC3339)))
			return false
		}
		r.paid = granted
	}
	r.paid--
	r.judgments++
	r.shares.count(namespace, r.usage)
	return true
}

// giveBack returns what was paid in advance. It also updates the metric in an audit that
// judged nothing.
func (r *run) giveBack(ctx context.Context) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTime)
	defer cancel()
	used, err := r.state.giveBack(ctx, r.paid, r.now())
	if err != nil {
		log.FromContext(ctx).Info("Could not correct the count of judgments, it is too high now", "by", r.paid, "error", err.Error())
		return
	}
	r.paid = 0
	metrics.DailyJudgments(used.Judgments, r.config.MaxPerDay)
}

var errFull = fmt.Errorf("%d reports are full", maxReports)

// reserve makes room for results before anything is judged for a namespace, so that
// nothing is paid for that can't be stored.
func (r *run) reserve(ctx context.Context, n *namespaceReports) bool {
	if n.unwritable != nil {
		return false
	}
	r.mu.Lock()
	var err error
	if n.largest < 0 {
		_, err = n.render(false)
	}
	unsaved := n.unsaved
	r.mu.Unlock()
	if err == nil && (len(n.saved) == 0 || unsaved >= saveBytes || n.largest+unsaved >= growBytes) {
		err = r.saveOne(ctx, n, false)
	}
	if err == nil && n.largest >= growBytes {
		if n.count >= maxReports {
			err = errFull
		} else {
			n.count *= 2
			if err = r.saveOne(ctx, n, false); err != nil {
				n.count /= 2
			}
		}
	}
	if err != nil {
		r.notSaved(ctx, n, err)
	}
	return err == nil
}

// save writes the reports that changed. A namespace whose reports can't be written
// doesn't keep the others from being saved.
func (r *run) save(ctx context.Context, last bool) {
	r.mu.Lock()
	namespaces := make([]*namespaceReports, 0, len(r.namespaces))
	for _, n := range r.namespaces {
		if last || n.dirty && n.unwritable == nil {
			namespaces = append(namespaces, n)
		}
	}
	r.mu.Unlock()
	for _, n := range namespaces {
		if err := r.saveOne(ctx, n, last); err != nil {
			r.notSaved(ctx, n, err)
		}
	}
}

func (r *run) saveOne(ctx context.Context, n *namespaceReports, last bool) error {
	r.mu.Lock()
	reports, err := n.render(last)
	n.dirty, n.unsaved = false, 0
	r.mu.Unlock()
	if err != nil {
		return err
	}
	return n.save(ctx, r.client, reports)
}

// notSaved leaves out a namespace whose reports can't be written. Nothing that happens in
// one namespace, such as a ResourceQuota, a report of the same name or full reports,
// affects the others.
func (r *run) notSaved(ctx context.Context, n *namespaceReports, err error) {
	if ctx.Err() != nil || n.unwritable != nil {
		return
	}
	n.unwritable = err
	if namespaceIsGone(err) {
		return
	}
	log.FromContext(ctx).Error(err, "Could not write the policy reports of a namespace", "namespace", n.namespace)
	if !apierrors.IsForbidden(err) || r.stopReason != "" {
		return
	}
	if allowed, reviewErr := mayWriteReports(ctx, r.client, n.namespace); reviewErr == nil && !allowed {
		r.stop(policyv1alpha1.ReasonReportsUnavailable, "the policy reports can't be written: "+err.Error())
	}
}

// unwritable counts the namespaces whose reports couldn't be written.
func (r *run) unwritable() int {
	count := 0
	for _, n := range r.namespaces {
		if n.unwritable != nil && !namespaceIsGone(n.unwritable) {
			count++
		}
	}
	return count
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
				record.drop(func(f finding) bool {
					return !slices.ContainsFunc(r.rules, func(rule *policyv1alpha1.Rule) bool {
						return rule.Name == f.rule && match.Covers(rule.Spec.Match, match.Resource{
							Group: key.resource.Group, Resource: key.resource.Resource, Namespaced: n.namespace != "", Namespace: n.namespace,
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
		for resource, marks := range n.compliant {
			for mark, object := range marks {
				if !object.seen && !r.keep(resource) && !r.keptMarks[marksOf{n.namespace, resource}] {
					delete(marks, mark)
				}
			}
		}
	}
}

func (r *run) keep(resource schema.GroupResource) bool {
	return r.kept[resource] || r.kinds.Failed[resource.Group] != nil
}
