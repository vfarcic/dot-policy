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
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/go-logr/logr"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	utiljson "k8s.io/apimachinery/pkg/util/json"

	"github.com/vfarcic/dot-policy/internal/crd"
	"github.com/vfarcic/dot-policy/internal/redact"
)

// Defaults for Config.
const (
	DefaultThreshold = 0.7
	// DefaultThresholdWithoutLLM is lower because nobody corrects a low score then. See
	// "Without the LLM" in docs/judging.md for the numbers.
	DefaultThresholdWithoutLLM = 0.5
	DefaultMaxManifestBytes    = 128 * 1024
	DefaultMaxRuleTokens       = 12_000
	DefaultMaxFieldBytes       = 24 * 1024
	DefaultCacheSize           = 10_000
	DefaultCacheBytes          = 16 << 20
	DefaultMaxConcurrent       = 16
	DefaultTimeout             = 25 * time.Second

	// ruleOverheadTokens is what a rule costs besides its text: its question.
	ruleOverheadTokens = 100

	maxExplanation = 1000 // characters

	// maxWithSchema is how many manifests can have their CRD's schema at the same time.
	maxWithSchema = 4

	// noExplanation is for a violation that the LLM confirmed without saying why. It
	// still counts: the manifest can ask for an empty explanation.
	noExplanation = "The model found a violation, but gave no explanation."

	// noLLM takes the place of the LLM's ID in a question. No LLM has this ID.
	noLLM = "none, the decision model decides"

	// DecidedAlone starts the explanation of a verdict that is ByClassifier. The text of the
	// rule follows.
	DecidedAlone = "The classifier decided this, without an explanation."
)

var (
	// ErrSecret is returned for a Secret, which is never sent to a judge.
	ErrSecret = errors.New("a Secret is never judged")
	// ErrInvalidInput is returned for rules or an object that can't be judged.
	ErrInvalidInput = errors.New("invalid input")
)

// Config configures an Engine. The zero value of an optional field means its
// default.
type Config struct {
	DecisionModel DecisionModel // required
	LLM           LLM           // required, unless WithoutLLM is set
	// WithoutLLM makes every score below the threshold a violation. It has to be asked for,
	// so that a missing LLM is never taken for it.
	WithoutLLM bool
	Schemas    SchemaSource // optional; without it the LLM gets no field descriptions

	// Threshold is the score from which a manifest is admitted without asking the
	// LLM. Scores of different models aren't comparable, so set it together with
	// DecisionModel. The default depends on WithoutLLM.
	Threshold float64
	// MaxManifestBytes limits the manifest as YAML, before and after redaction,
	// without what is never judged. A smaller one can still turn out too big for a
	// model.
	MaxManifestBytes int
	// MaxRuleTokens limits all rules for a manifest together, by a cautious
	// estimate. It has to leave room for the manifest in the decision model's
	// context: when a request with fewer rule tokens is too big, the manifest is
	// what made it so.
	MaxRuleTokens int
	// MaxFieldBytes limits the field descriptions.
	MaxFieldBytes int
	// RedactPaths are redacted in addition to what is recognized as a secret. See
	// redact.ParsePath for the syntax.
	RedactPaths []string
	// CacheSize is the number of manifests whose verdicts are kept. -1 disables
	// the cache.
	CacheSize int
	// CacheBytes limits the memory the cached verdicts take, approximately.
	CacheBytes int
	// MaxConcurrent limits how many manifests the judges work on at the same time.
	// The others wait. Identical manifests share a judgment and count once.
	MaxConcurrent int
	// Timeout limits a judgment as a whole, including waiting for others. The judges
	// have their own timeouts.
	Timeout time.Duration

	Logger logr.Logger
	Hooks  Hooks
}

// Engine judges manifests. It is safe for concurrent use.
type Engine struct {
	config      Config
	redactPaths []redact.Path
	cache       *cache
	// preparing limits how many manifests are redacted at the same time, which
	// takes CPU and memory but no judge.
	preparing chan struct{}
	// withSchema limits how many of them have a schema, which can take megabytes, or read it.
	withSchema chan struct{}
	// hashKey makes cache keys useless for guessing what a manifest contained.
	hashKey []byte
}

// New returns an Engine.
func New(config Config) (*Engine, error) {
	switch {
	case config.DecisionModel == nil || config.LLM == nil && !config.WithoutLLM:
		return nil, errors.New("a decision model and an LLM are required")
	case config.WithoutLLM:
		config.LLM = nil
		setDefault(&config.Threshold, DefaultThresholdWithoutLLM)
	default:
		setDefault(&config.Threshold, DefaultThreshold)
	}
	setDefault(&config.MaxManifestBytes, DefaultMaxManifestBytes)
	setDefault(&config.MaxRuleTokens, DefaultMaxRuleTokens)
	setDefault(&config.MaxFieldBytes, DefaultMaxFieldBytes)
	setDefault(&config.CacheSize, DefaultCacheSize)
	setDefault(&config.CacheBytes, DefaultCacheBytes)
	setDefault(&config.MaxConcurrent, DefaultMaxConcurrent)
	setDefault(&config.Timeout, DefaultTimeout)
	if !validScore(config.Threshold) {
		return nil, fmt.Errorf("threshold %v is not between 0 and 1", config.Threshold)
	}
	if min(config.MaxManifestBytes, config.MaxRuleTokens, config.MaxFieldBytes, config.CacheBytes, config.MaxConcurrent) < 0 ||
		config.Timeout < 0 {
		return nil, errors.New("limits must be positive")
	}
	e := &Engine{
		config:     config,
		cache:      newCache(max(config.CacheSize, 0), config.CacheBytes, config.MaxConcurrent),
		preparing:  make(chan struct{}, runtime.GOMAXPROCS(0)),
		withSchema: make(chan struct{}, maxWithSchema),
		hashKey:    make([]byte, sha256.Size),
	}
	for _, path := range config.RedactPaths {
		parsed, err := redact.ParsePath(path)
		if err != nil {
			return nil, err
		}
		e.redactPaths = append(e.redactPaths, parsed)
	}
	if _, err := rand.Read(e.hashKey); err != nil {
		return nil, err
	}
	return e, nil
}

func setDefault[T comparable](value *T, def T) {
	var zero T
	if *value == zero {
		*value = def
	}
}

func validScore(score float64) bool { return score >= 0 && score <= 1 } // false for NaN

// Threshold returns the score that rules without one of their own need.
func (e *Engine) Threshold() float64 { return e.config.Threshold }

// Timeout returns the limit for a judgment as a whole.
func (e *Engine) Timeout() time.Duration { return e.config.Timeout }

// MaxManifestBytes returns the limit for a manifest.
func (e *Engine) MaxManifestBytes() int { return e.config.MaxManifestBytes }

// Unencrypted lists the judges that manifests are sent to over plain http. The
// caller should warn about them at startup.
func (e *Engine) Unencrypted() []Component {
	var components []Component
	for component, model := range map[Component]any{ComponentDecisionModel: e.config.DecisionModel, ComponentLLM: e.config.LLM} {
		if m, ok := model.(interface{ Unencrypted() bool }); ok && m.Unencrypted() {
			components = append(components, component)
		}
	}
	slices.Sort(components)
	return components
}

// Judge judges the manifest against every rule. An error means that nothing was
// judged because of what the caller passed (ErrSecret or ErrInvalidInput). When a
// judge can't answer, there is no error: the verdicts say so.
func (e *Engine) Judge(ctx context.Context, input Input) (Result, error) {
	deadline := time.Now().Add(e.config.Timeout)
	p, err := e.prepareUntil(ctx, input, deadline)
	if err != nil {
		return Result{}, err
	}
	return p.judgeUntil(ctx, deadline, false), nil
}

// Prepare does everything that comes before asking the judges, so that a caller who
// remembers verdicts can look at the fingerprint first. The errors are Judge's.
func (e *Engine) Prepare(ctx context.Context, input Input) (*Prepared, error) {
	return e.prepareUntil(ctx, input, time.Now().Add(e.config.Timeout))
}

// Fingerprint is a hash of everything that affects the verdicts.
type Fingerprint [sha256.Size]byte

// Prepared is a manifest that is ready to be judged.
type Prepared struct {
	engine      *Engine
	judgment    judgment
	fingerprint Fingerprint
	// verdicts is set if the manifest can't be sent to the judges.
	verdicts []Verdict
}

// Fingerprint identifies what the judges are asked: the redacted manifest without
// what Kubernetes maintains, the field descriptions, the rules and thresholds, and
// the models. Unlike the verdict cache's key it is the same after a restart, and it
// doesn't depend on redacted values. It is a plain hash and says nothing about the
// verdicts: a caller who stores it where others can read or write has to protect it, as
// audit does. It returns false if the manifest can't be sent to the judges. Judge then
// says why, without asking them.
func (p *Prepared) Fingerprint() (Fingerprint, bool) {
	return p.fingerprint, p.verdicts == nil
}

// Free reports whether Judge would answer without asking the judges, because the
// verdicts are known or because they are being asked already.
func (p *Prepared) Free() bool {
	return p.verdicts != nil || len(p.judgment.rules) == 0 || p.engine.cache.has(p.judgment.key)
}

// Judge asks the judges. The time limit starts now.
func (p *Prepared) Judge(ctx context.Context) Result {
	return p.judgeUntil(ctx, time.Now().Add(p.engine.config.Timeout), false)
}

// JudgeAside is Judge without a place among the judgments that MaxConcurrent allows, so that
// it doesn't make others wait. The caller limits how many there are.
func (p *Prepared) JudgeAside(ctx context.Context) Result {
	return p.judgeUntil(ctx, time.Now().Add(p.engine.config.Timeout), true)
}

func (p *Prepared) judgeUntil(ctx context.Context, deadline time.Time, aside bool) Result {
	rules := p.judgment.rules
	if len(rules) == 0 {
		return Result{}
	}
	verdicts, cached := p.verdicts, false
	if verdicts == nil {
		verdicts, cached = p.engine.judge(ctx, p.judgment, deadline, aside)
	}
	result := Result{Verdicts: make([]Verdict, len(rules)), Cached: cached, Redacted: p.judgment.redacted}
	for i, rule := range rules {
		result.Verdicts[rule.position] = verdicts[i]
	}
	return result
}

func (e *Engine) prepareUntil(ctx context.Context, input Input, deadline time.Time) (*Prepared, error) {
	if redact.IsSecret(input.Object) {
		return nil, ErrSecret
	}
	rules, err := e.rules(input.Rules)
	if err != nil {
		return nil, err
	}
	object, err := trim(input)
	if err != nil {
		return nil, err
	}
	p := &Prepared{engine: e}
	if len(rules) == 0 {
		return p, nil
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	p.judgment, p.verdicts = e.prepare(ctx, object, rules)
	if p.verdicts == nil {
		if p.fingerprint, err = e.fingerprint(p.judgment); err != nil {
			p.verdicts = e.failAll(p.judgment, internalFailure())
		}
	}
	return p, nil
}

// orderedRule is a rule with its threshold resolved.
type orderedRule struct {
	RuleText
	name      string
	threshold float64
	position  int // in Input.Rules
}

// rules sorts the rules by name, so that their order doesn't affect the verdicts
// or the cache.
func (e *Engine) rules(input []Rule) ([]orderedRule, error) {
	rules := make([]orderedRule, len(input))
	for i, r := range input {
		threshold := e.config.Threshold
		if r.Threshold != nil {
			threshold = *r.Threshold
		}
		if r.Name == "" || strings.TrimSpace(r.Text) == "" || !validScore(threshold) {
			return nil, fmt.Errorf("%w: rule %q needs a name, a text and a threshold between 0 and 1", ErrInvalidInput, r.Name)
		}
		rules[i] = orderedRule{Text: r.Text, name: r.Name, threshold: threshold, position: i}
	}
	slices.SortFunc(rules, func(a, b orderedRule) int { return strings.Compare(a.name, b.name) })
	for i := range rules {
		if i > 0 && rules[i].name == rules[i-1].name {
			return nil, fmt.Errorf("%w: two rules are named %q", ErrInvalidInput, rules[i].name)
		}
		rules[i].ID = fmt.Sprintf("R%d", i+1)
	}
	return rules, nil
}

// maintainedMetadata is what Kubernetes maintains, as listed in the PRD under
// "What counts as a change".
var maintainedMetadata = []string{
	"managedFields", "resourceVersion", "generation", "uid", "creationTimestamp",
	"deletionTimestamp", "deletionGracePeriodSeconds", "selfLink",
}

// trim returns a copy of the manifest without what is never judged.
func trim(input Input) (map[string]any, error) {
	data, err := json.Marshal(input.Object)
	if err != nil {
		return nil, fmt.Errorf("%w: the object isn't valid JSON", ErrInvalidInput)
	}
	var object map[string]any
	if err := utiljson.Unmarshal(data, &object); err != nil {
		return nil, fmt.Errorf("%w: the object isn't valid JSON", ErrInvalidInput)
	}
	apiVersion, _ := object["apiVersion"].(string)
	kind, _ := object["kind"].(string)
	if apiVersion == "" || kind == "" {
		return nil, fmt.Errorf("%w: the object has no apiVersion or kind", ErrInvalidInput)
	}
	if metadata, ok := object[metadataField].(map[string]any); ok {
		for _, field := range maintainedMetadata {
			delete(metadata, field)
		}
		if annotations, ok := metadata["annotations"].(map[string]any); ok {
			delete(annotations, redact.LastAppliedAnnotation)
			if len(annotations) == 0 {
				delete(metadata, "annotations")
			}
		}
	}
	if input.HasStatusSubresource {
		delete(object, statusField)
	}
	return object, nil
}

// judgment is one manifest on its way through the judges.
type judgment struct {
	resource Resource
	manifest string // redacted
	fields   string
	secrets  redact.Values
	redacted []string // paths
	rules    []orderedRule
	key      cacheKey
	// late says that others used up time that the judges should have had.
	late bool
}

// judge returns verdicts in the order of the judgment's rules.
func (e *Engine) judge(ctx context.Context, j judgment, deadline time.Time, aside bool) (verdicts []Verdict, cached bool) {
	verdicts, cached, err := e.cache.do(ctx, j.key, deadline, aside, func(ctx context.Context) []Verdict {
		if ctx.Err() != nil {
			return e.failAll(j, waitFailure(ctx.Err(), "too many other manifests are being judged"))
		}
		asked := j // the caller may be gone, or read it at the same time
		asked.late = time.Until(deadline) < e.config.Timeout*19/20
		return e.ask(ctx, asked)
	})
	if err != nil {
		return e.failAll(j, waitFailure(err, "the caller stopped waiting for the judges")), false
	}
	return verdicts, cached
}

// waitFailure is for a context that ended before there was an answer.
func waitFailure(err error, message string) Failure {
	reason := ReasonCanceled
	if errors.Is(err, context.DeadlineExceeded) {
		reason = ReasonTimeout
	}
	return Failure{Component: ComponentEngine, Reason: reason, Message: message, Interrupted: true}
}

// prepare redacts the manifest. It returns verdicts only if the manifest can't be
// sent to the judges.
func (e *Engine) prepare(ctx context.Context, object map[string]any, rules []orderedRule) (judgment, []Verdict) {
	j := judgment{resource: resourceOf(object), rules: rules}
	const interrupted = "there was no time left to prepare the manifest"
	// The slots of preparing are for work that takes CPU. A lookup can wait for the API server,
	// so it never holds one: built-in kinds would wait too. A schema isn't kept while
	// waiting for a slot of withSchema. The source then has it in its cache, or reads it again.
	schema, schemaErr := e.schema(ctx, object)
	if schema != nil {
		select {
		case e.withSchema <- struct{}{}:
			defer func() { <-e.withSchema }()
		case <-ctx.Done():
			return j, e.failAll(j, waitFailure(ctx.Err(), interrupted))
		}
		schema, schemaErr = e.schema(ctx, object)
	}
	select {
	case e.preparing <- struct{}{}:
		defer func() { <-e.preparing }()
	case <-ctx.Done():
		return j, e.failAll(j, waitFailure(ctx.Err(), interrupted))
	}

	// Before anything whose cost depends on what is in the manifest.
	limit := e.config.MaxManifestBytes
	tooBig := fmt.Sprintf("the manifest is too big to judge: the limit is %d bytes", limit)
	if _, err := render(object, limit); err != nil {
		return j, e.unrendered(j, err, tooBig)
	}
	if schemaErr != nil {
		return j, e.failAll(j, failureFrom(ctx, ComponentSchemas, schemaErr, redact.Values{}))
	}
	original, err := json.Marshal(object)
	if err != nil {
		return j, e.failAll(j, internalFailure())
	}
	redacted, err := redact.Manifest(ctx, object, schema, e.redactPaths, limit)
	if errors.Is(err, redact.ErrTooMuchWork) {
		return j, e.tooBig(j, ManifestTooBig, ComponentEngine,
			"the manifest is too complex to judge: finding the secrets in it takes too much work, for example because of documents nested in strings")
	}
	if err != nil {
		return j, e.failAll(j, waitFailure(err, interrupted))
	}
	j.secrets, j.redacted = redacted.Values, redacted.Paths
	if j.manifest, err = render(object, limit); err != nil {
		return j, e.unrendered(j, err, tooBig)
	}
	if tokens, limit := ruleTokens(rules), e.config.MaxRuleTokens; tokens > limit {
		return j, e.tooBig(j, RulesTooBig, ComponentEngine, fmt.Sprintf(
			"the %d rules that cover this manifest are together too big to judge it: about %d tokens, and the limit is %d; "+
				"the manifest isn't the cause", len(rules), tokens, limit))
	}
	if !e.config.WithoutLLM { // nobody else reads them
		j.fields = crd.Describe(ctx, object, schema, e.config.MaxFieldBytes)
	}
	if ctx.Err() != nil {
		return j, e.failAll(j, waitFailure(ctx.Err(), interrupted))
	}
	if j.key, err = e.key(original, j); err != nil {
		return j, e.failAll(j, internalFailure())
	}
	return j, nil
}

func (e *Engine) schema(ctx context.Context, object map[string]any) (*apiextensionsv1.JSONSchemaProps, error) {
	if e.config.Schemas == nil {
		return nil, nil
	}
	return e.config.Schemas.Schema(ctx, (&unstructured.Unstructured{Object: object}).GroupVersionKind())
}

// unrendered is for an error of render.
func (e *Engine) unrendered(j judgment, err error, tooBig string) []Verdict {
	if errors.Is(err, errTooBig) {
		return e.tooBig(j, ManifestTooBig, ComponentEngine, tooBig)
	}
	return e.failAll(j, internalFailure())
}

func internalFailure() Failure {
	return Failure{Component: ComponentEngine, Reason: ReasonInternal, Message: "the manifest couldn't be prepared"}
}

func resourceOf(object map[string]any) Resource {
	u := unstructured.Unstructured{Object: object}
	gvk := u.GroupVersionKind()
	return Resource{
		Group: gvk.Group, Version: gvk.Version, Kind: gvk.Kind,
		Namespace: u.GetNamespace(), Name: u.GetName(), GenerateName: u.GetGenerateName(),
	}
}

// ruleTokens estimates the rules' share of a request, erring on the high side:
// English takes four to five characters per token, other scripts far fewer.
func ruleTokens(rules []orderedRule) int {
	tokens := 0
	for _, rule := range rules {
		ascii, other := 0, 0
		for _, c := range rule.Text {
			if c <= unicode.MaxASCII {
				ascii++
			} else {
				other++
			}
		}
		tokens += ascii/3 + 2*other + ruleOverheadTokens
	}
	return tokens
}

// question is everything that affects the verdicts. The order of its fields must not
// change: stored fingerprints depend on it.
type question struct {
	Original, Manifest, Fields, DecisionModel, LLM string
	Rules                                          []questionRule
}

type questionRule struct {
	Name, Text string
	Threshold  float64
}

func (e *Engine) question(j judgment) question {
	q := question{
		Manifest: j.manifest, Fields: j.fields,
		DecisionModel: e.config.DecisionModel.ID(), LLM: noLLM,
	}
	if !e.config.WithoutLLM {
		q.LLM = e.config.LLM.ID()
	}
	for _, r := range j.rules {
		q.Rules = append(q.Rules, questionRule{r.name, r.Text, r.threshold})
	}
	return q
}

// key identifies a judgment in the cache. It uses the manifest from before
// redaction, so that manifests that differ only in a secret don't share a verdict,
// and the redacted one, which depends on what is configured and on the CRD.
func (e *Engine) key(original []byte, j judgment) (cacheKey, error) {
	q := e.question(j)
	q.Original = string(original)
	sum, err := q.hash(e.hashKey)
	return cacheKey(sum), err
}

// fingerprint leaves out the original manifest: the judges never see redacted
// values, and a hash of them doesn't belong where others can read it.
func (e *Engine) fingerprint(j judgment) (Fingerprint, error) {
	sum, err := e.question(j).hash(nil)
	return Fingerprint(sum), err
}

func (q question) hash(key []byte) ([sha256.Size]byte, error) {
	data, err := json.Marshal(q)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return [sha256.Size]byte(mac.Sum(nil)), nil
}

// ask calls the judges.
func (e *Engine) ask(ctx context.Context, j judgment) (verdicts []Verdict) {
	defer func() {
		// It runs in its own goroutine, where a panic would end the process.
		if recover() != nil {
			verdicts = e.failAll(j, Failure{Component: ComponentEngine, Reason: ReasonInternal, Message: "a judge panicked"})
		}
	}()

	texts := make([]RuleText, len(j.rules))
	for i, rule := range j.rules {
		texts[i] = rule.RuleText
	}
	started := time.Now()
	scores, err := e.config.DecisionModel.Score(ctx, ScoreRequest{Manifest: j.manifest, Rules: texts})
	e.called(ComponentDecisionModel, started, scores.Usage, err)
	if err == nil {
		err = checkScores(scores.Scores, texts)
	}
	if errors.Is(err, ErrTooLarge) {
		return e.tooBig(j, ManifestTooBig, ComponentDecisionModel, "the manifest is too big for the decision model")
	}
	if err != nil {
		return e.failAll(j, judgeFailure(ctx, ComponentDecisionModel, err, j))
	}

	verdicts = make([]Verdict, len(j.rules))
	var low []RuleText
	for i, rule := range j.rules {
		score := scores.Scores[rule.ID]
		verdicts[i] = Verdict{Rule: rule.name, Score: score, Scored: true, Threshold: rule.threshold}
		switch {
		case score >= rule.threshold:
			verdicts[i].Outcome = Passed
		case e.config.WithoutLLM:
			verdicts[i].Outcome, verdicts[i].ByClassifier = Violated, true
			verdicts[i].Explanation = plain(DecidedAlone + " The rule: " + rule.Text)
		default:
			low = append(low, rule.RuleText)
		}
	}
	if len(low) > 0 {
		e.review(ctx, j, low, verdicts)
	}
	return verdicts
}

// review asks the LLM about the rules with a low score and completes their
// verdicts, which are the ones without an outcome.
func (e *Engine) review(ctx context.Context, j judgment, low []RuleText, verdicts []Verdict) {
	ask := func(fields string) (ReviewResponse, error) {
		started := time.Now()
		response, err := e.config.LLM.Review(ctx, ReviewRequest{Manifest: j.manifest, Fields: fields, Rules: low})
		e.called(ComponentLLM, started, response.Usage, err)
		return response, err
	}
	response, err := ask(j.fields)
	if errors.Is(err, ErrTooLarge) && j.fields != "" {
		// The manifest isn't to blame for the size of its CRD's descriptions.
		e.log(j).Info("The field descriptions don't fit the LLM, asking without them", "bytes", len(j.fields))
		response, err = ask("")
	}
	reviews := map[string]Review{}
	if err == nil {
		reviews, err = checkReviews(response.Reviews, low)
	}
	for i, rule := range j.rules {
		v := &verdicts[i]
		if v.Outcome != "" {
			continue
		}
		switch {
		case errors.Is(err, ErrTooLarge):
			v.tooBig(ManifestTooBig, Failure{Component: ComponentLLM, Reason: ReasonManifestTooBig, Message: "the manifest is too big for the LLM"})
			e.failed(j, *v)
		case err != nil:
			v.fail(judgeFailure(ctx, ComponentLLM, err, j))
			e.failed(j, *v)
		default:
			review := reviews[rule.ID]
			v.Explanation = plain(j.secrets.Scrub(review.Explanation))
			v.Outcome = Violated
			if !review.Violated {
				v.Outcome = Overturned
				e.overturned(j, *v)
			}
		}
	}
}

func checkScores(scores map[string]float64, rules []RuleText) error {
	for _, rule := range rules {
		score, ok := scores[rule.ID]
		if !ok {
			return &Error{ReasonInvalidAnswer, "the answer has no score for one of the rules"}
		}
		if !validScore(score) {
			return &Error{ReasonInvalidAnswer, "the answer has a score that is not between 0 and 1"}
		}
	}
	return nil
}

func checkReviews(reviews []Review, rules []RuleText) (map[string]Review, error) {
	byID := make(map[string]Review, len(reviews))
	for _, review := range reviews {
		if _, ok := byID[review.RuleID]; ok {
			return nil, &Error{ReasonInvalidAnswer, "the answer reviews a rule twice"}
		}
		if plain(review.Explanation) == "" {
			if review.Violated {
				review.Explanation = noExplanation
				byID[review.RuleID] = review
				continue
			}
			return nil, &Error{ReasonInvalidAnswer, "the answer has no explanation for one of the rules"}
		}
		byID[review.RuleID] = review
	}
	for _, rule := range rules {
		if _, ok := byID[rule.ID]; !ok {
			return nil, &Error{ReasonInvalidAnswer, "the answer doesn't review one of the rules"}
		}
	}
	if len(byID) != len(rules) {
		return nil, &Error{ReasonInvalidAnswer, "the answer reviews a rule it wasn't asked about"}
	}
	return byID, nil
}

// plain makes text safe to show on a terminal and limits its length.
func plain(text string) string {
	text = strings.Map(func(c rune) rune {
		switch {
		case unicode.IsSpace(c):
			return ' '
		case unicode.IsControl(c), unicode.Is(unicode.Cf, c):
			return -1
		}
		return c
	}, text)
	runes := []rune(strings.Join(strings.Fields(text), " "))
	if len(runes) > maxExplanation {
		return string(runes[:maxExplanation]) + "…"
	}
	return string(runes)
}

// judgeFailure is for a judge that was asked. If the time for the judgment ends and nobody
// else used up any of it, the judge had all the time it is ever given.
func judgeFailure(ctx context.Context, component Component, err error, j judgment) Failure {
	failure := failureFrom(ctx, component, err, j.secrets)
	failure.Interrupted = failure.Interrupted && j.late
	return failure
}

// failureFrom describes err without what must not be shown or logged. ctx is what the
// judge was called with.
func failureFrom(ctx context.Context, component Component, err error, secrets redact.Values) Failure {
	failure := Failure{Component: component, Reason: ReasonUnavailable, Message: err.Error(), Interrupted: ctx.Err() != nil}
	var judgeError *Error
	switch {
	case errors.As(err, &judgeError):
		failure.Reason, failure.Message = judgeError.Reason, judgeError.Message
	case errors.Is(err, context.DeadlineExceeded):
		failure.Reason = ReasonTimeout
	case errors.Is(err, context.Canceled):
		failure.Reason = ReasonCanceled
	case component != ComponentSchemas:
		// It could quote the manifest.
		failure.Message = "unexpected error"
	}
	failure.Message = plain(secrets.Scrub(failure.Message))
	return failure
}

func (v *Verdict) fail(failure Failure) {
	v.Outcome, v.Failure = CouldNotJudge, failure
	v.Explanation = fmt.Sprintf("Could not judge: %s failed (%s): %s.", failure.Component, failure.Reason, failure.Message)
}

func (v *Verdict) tooBig(outcome Outcome, failure Failure) {
	v.Outcome, v.Failure = outcome, failure
	v.Explanation = strings.ToUpper(failure.Message[:1]) + failure.Message[1:] + "."
}

// eachFailed returns a verdict per rule, completed by fail and reported.
func (e *Engine) eachFailed(j judgment, fail func(*Verdict)) []Verdict {
	verdicts := make([]Verdict, len(j.rules))
	for i, rule := range j.rules {
		verdicts[i] = Verdict{Rule: rule.name, Threshold: rule.threshold}
		fail(&verdicts[i])
		e.failed(j, verdicts[i])
	}
	return verdicts
}

func (e *Engine) failAll(j judgment, failure Failure) []Verdict {
	return e.eachFailed(j, func(v *Verdict) { v.fail(failure) })
}

func (e *Engine) tooBig(j judgment, outcome Outcome, component Component, message string) []Verdict {
	reason := ReasonManifestTooBig
	if outcome == RulesTooBig {
		reason = ReasonRulesTooBig
	}
	return e.eachFailed(j, func(v *Verdict) { v.tooBig(outcome, Failure{Component: component, Reason: reason, Message: message}) })
}

func (e *Engine) called(component Component, started time.Time, usage Usage, err error) {
	if e.config.Hooks.Called != nil {
		e.config.Hooks.Called(Call{Component: component, Duration: time.Since(started), Usage: usage, Err: err})
	}
}

func (e *Engine) failed(j judgment, v Verdict) {
	e.log(j).Info("Could not judge", "rule", v.Rule,
		"component", v.Failure.Component, "reason", v.Failure.Reason, "message", v.Failure.Message)
	if e.config.Hooks.Failed != nil {
		e.config.Hooks.Failed(v.Rule, j.resource, v.Failure)
	}
}

// overturned records the only way a low score becomes an admission.
func (e *Engine) overturned(j judgment, v Verdict) {
	// The explanation may quote the manifest, so only the hook gets it.
	e.log(j).Info("The LLM overturned a rejection", "rule", v.Rule, "score", v.Score, "threshold", v.Threshold)
	if e.config.Hooks.Overturned != nil {
		e.config.Hooks.Overturned(Overturn{
			Rule: v.Rule, Resource: j.resource, Score: v.Score, Threshold: v.Threshold, Explanation: v.Explanation,
		})
	}
}

func (e *Engine) log(j judgment) logr.Logger {
	r := j.resource
	return e.config.Logger.WithValues("group", r.Group, "version", r.Version, "kind", r.Kind,
		"namespace", r.Namespace, "name", r.Name, "generateName", r.GenerateName)
}
