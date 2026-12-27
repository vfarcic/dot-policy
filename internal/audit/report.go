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
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/runtime/schema"

	policyv1alpha1 "github.com/vfarcic/dot-policy/api/v1alpha1"
	"github.com/vfarcic/dot-policy/internal/judge"
)

// The version that Kyverno writes by default and Policy Reporter reads. See the PRD.
var reportVersion = schema.GroupVersion{Group: "wgpolicyk8s.io", Version: "v1alpha2"}

const (
	namespacedReport = "PolicyReport"
	clusterReport    = "ClusterPolicyReport"

	namespacedReports = "policyreports"
	clusterReports    = "clusterpolicyreports"

	reportName     = "dot-policy" // of the first one; the others get a number
	managedByLabel = "app.kubernetes.io/managed-by"
	reportSource   = "dot-policy"

	// compliantAnnotation remembers what complies, so that it isn't judged again: per
	// resource, in base64, a mark and the number of rules for every object.
	compliantAnnotation = "policy.devopstoolkit.ai/compliant"

	// A report has to stay below what etcd accepts, 1.5 MiB by default, and its
	// annotations below 256 KiB. Marks therefore count twice. From growBytes, the
	// results are spread over twice as many reports before anything else is judged, and
	// what is judged between two writes adds little more than saveBytes. A single
	// object's results stay together.
	growBytes = 400 * 1024
	saveBytes = 200 * 1024
	fullBytes = 1000 * 1024
	// maxReports is per namespace, and a power of two. Together with growBytes it has
	// room for about 30,000 violations.
	maxReports = 64
	// maxReportBytes is what a report can have that audit wrote. Bigger ones aren't
	// decoded.
	maxReportBytes = 2 << 20

	// Objects that can't be sent to the judges and exempted ones cost no judgment, so no
	// other limit applies to them, and there is a result for each rule. More than these are
	// only counted, per namespace and in all, so that they don't fill the memory. The two
	// are counted apart, so that exemptions don't take the place of failures.
	maxFreeInNamespace = 1000
	maxFree            = 20_000

	maxRedactedBytes = 2000

	resultFail  = "fail"
	resultError = "error"
	resultSkip  = "skip"

	modelPrefix = "Written by a model: "
)

// The properties of a result.
const (
	propertyResource    = "resource"
	propertyFingerprint = "fingerprint"
	propertySeal        = "seal"
	propertyPassed      = "rulesPassed"
	propertyOutcome     = "outcome"
	propertyReason      = "reason"
	propertyAttempts    = "attempts"
	propertyWrittenBy   = "messageWrittenBy"
	propertyMode        = "mode"
	propertyRedacted    = "redactedFields"
	propertyOutdated    = "outdated"
	propertyRetried     = "retriedAt"
	propertyExemption   = "exemption"
	propertyExpires     = "expiresAt"

	writtenByModel = "model"
	propertyTrue   = "true"
)

type policyReport struct {
	APIVersion string         `json:"apiVersion"`
	Kind       string         `json:"kind"`
	Metadata   reportMetadata `json:"metadata"` // not ObjectMeta: controller-gen would write a CRD
	Summary    reportSummary  `json:"summary"`
	Results    []reportResult `json:"results,omitempty"`
}

type reportMetadata struct {
	Name            string            `json:"name"`
	Namespace       string            `json:"namespace,omitempty"`
	ResourceVersion string            `json:"resourceVersion,omitempty"`
	Labels          map[string]string `json:"labels,omitempty"`
	Annotations     map[string]string `json:"annotations,omitempty"`
}

type reportSummary struct {
	Pass  int64 `json:"pass"`
	Fail  int64 `json:"fail"`
	Warn  int64 `json:"warn"`
	Error int64 `json:"error"`
	Skip  int64 `json:"skip"`
}

type reportResult struct {
	Source     string            `json:"source"`
	Policy     string            `json:"policy"`
	Severity   string            `json:"severity,omitempty"`
	Result     string            `json:"result"`
	Scored     bool              `json:"scored"`
	Message    string            `json:"message"`
	Timestamp  reportTime        `json:"timestamp"`
	Resources  []reportResource  `json:"resources"`
	Properties map[string]string `json:"properties,omitempty"`
}

type reportTime struct {
	Seconds int64 `json:"seconds"`
	Nanos   int64 `json:"nanos"`
}

type reportResource struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Namespace  string `json:"namespace,omitempty"`
	Name       string `json:"name"`
	UID        string `json:"uid,omitempty"`
}

// checksum identifies what audit writes, whatever others added.
func (r *policyReport) checksum() ([sha256.Size]byte, error) {
	data, err := json.Marshal([]any{r.Metadata.Labels[managedByLabel], r.Metadata.Annotations[compliantAnnotation], r.Summary, r.Results})
	return sha256.Sum256(data), err
}

func compareResources(a, b schema.GroupResource) int {
	return cmp.Or(strings.Compare(a.Group, b.Group), strings.Compare(a.Resource, b.Resource))
}

func compareKeys(a, b objectKey) int {
	return cmp.Or(compareResources(a.resource, b.resource), strings.Compare(a.name, b.name))
}

// finding is a rule that an object violates or couldn't be judged against.
type finding struct {
	rule     string
	severity policyv1alpha1.Severity
	mode     policyv1alpha1.RuleMode
	outcome  judge.Outcome
	reason   string // of the last failure
	message  string
	seconds  int64 // when it was found
	// retried is when a judge last failed to say whether an old violation still is one.
	// It is 0 if none failed since.
	retried int64
}

// isError is false for a violation, also for an old one.
func (f finding) isError() bool { return f.outcome != judge.Violated }

// unanswered reports whether the last judgment gave no answer.
func (f finding) unanswered() bool { return f.isError() || f.retried != 0 }

// failedAt returns when a judge failed, in seconds, if asking again can help.
func (f finding) failedAt() (seconds int64, ok bool) {
	if f.retried != 0 {
		return f.retried, true
	}
	return f.seconds, f.outcome == judge.CouldNotJudge
}

// record is an object with findings.
type record struct {
	// question is what the judges were asked. It includes the rules, so there is a
	// finding or a pass for each of them, as long as no finding is dropped.
	question   seal
	apiVersion string
	kind       string
	uid        string
	passed     int // rules
	attempts   int // in a row without an answer
	redacted   string
	// outdated says that the object or the rules changed since.
	outdated bool
	findings []finding
	seen     bool // in this audit
}

func (r *record) unanswered() bool { return slices.ContainsFunc(r.findings, finding.unanswered) }

// answers reports whether the record says for each of the rules what the answer to the
// question was.
func (r *record) answers(question seal, rules []*policyv1alpha1.Rule) bool {
	if question == (seal{}) || !r.question.equal(question) || r.passed+len(r.findings) != len(rules) {
		return false
	}
	return !slices.ContainsFunc(r.findings, func(f finding) bool { return !hasRule(rules, f.rule) })
}

// drop removes findings. The record then no longer answers its question.
func (r *record) drop(remove func(finding) bool) {
	before := len(r.findings)
	if r.findings = slices.DeleteFunc(r.findings, remove); len(r.findings) != before {
		r.question, r.passed = seal{}, 0
	}
}

func hasRule(rules []*policyv1alpha1.Rule, name string) bool {
	return slices.ContainsFunc(rules, func(rule *policyv1alpha1.Rule) bool { return rule.Name == name })
}

// compliant is an object that violates no rule.
type compliant struct {
	rules uint16
	seen  bool
}

// skippedObject is an object that rules aren't applied to because of an exemption. Every
// audit finds this out again, except for the time.
type skippedObject struct {
	apiVersion string
	kind       string
	uid        string
	rules      []skip
	seen       bool // in this audit
}

type skip struct {
	rule      string
	severity  policyv1alpha1.Severity
	mode      policyv1alpha1.RuleMode
	exemption string // name
	expires   string
	message   string
	seconds   int64 // when it was noticed
}

// skipTexts are the texts that all results of an exemption share.
type skipTexts struct{ message, expires string }

// skipOf returns what is reported about the rule. The caller holds mu.
func (r *run) skipOf(e exempted) skip {
	texts, ok := r.skipTexts[e.exemption]
	if !ok {
		texts.message = "Exempted: " + e.exemption.Spec.Reason
		if e.exemption.Spec.ExpiresAt != nil {
			texts.expires = e.exemption.Spec.ExpiresAt.UTC().Format(time.RFC3339)
		}
		r.skipTexts[e.exemption] = texts
	}
	return skip{
		rule: e.rule.Name, severity: e.rule.Spec.Severity, mode: e.rule.Spec.Mode, exemption: e.exemption.Name,
		message: texts.message, expires: texts.expires, seconds: r.now().Unix(),
	}
}

func (c *contents) skippedResults(key objectKey, o *skippedObject) []reportResult {
	results := make([]reportResult, 0, len(o.rules))
	proof := c.seals.skipped(c.namespace, key, o).String()
	for _, s := range o.rules {
		properties := map[string]string{
			propertyResource: key.resource.String(), propertyMode: string(s.mode), propertyExemption: s.exemption,
			propertySeal: proof,
		}
		if s.expires != "" {
			properties[propertyExpires] = s.expires
		}
		results = append(results, reportResult{
			Source: reportSource, Policy: s.rule, Severity: string(s.severity), Result: resultSkip, Scored: false, Message: s.message,
			Timestamp:  reportTime{Seconds: s.seconds},
			Resources:  []reportResource{{o.apiVersion, o.kind, c.namespace, key.name, o.uid}},
			Properties: properties,
		})
	}
	return results
}

// contents is what the reports of one namespace say. Everything that was read from them
// was written by audit: see seals.
type contents struct {
	seals     seals
	namespace string
	skipped   map[objectKey]*skippedObject
	findings  map[objectKey]*record
	compliant map[schema.GroupResource]map[seal]compliant
}

func newContents(s seals, namespace string) contents {
	return contents{
		seals: s, namespace: namespace, skipped: map[objectKey]*skippedObject{}, findings: map[objectKey]*record{},
		compliant: map[schema.GroupResource]map[seal]compliant{},
	}
}

func (c *contents) empty() bool {
	for _, marks := range c.compliant {
		if len(marks) > 0 {
			return false
		}
	}
	return len(c.skipped)+len(c.findings) == 0
}

func (c *contents) addCompliant(r schema.GroupResource, mark seal, value compliant) {
	if c.compliant[r] == nil {
		c.compliant[r] = map[seal]compliant{}
	}
	c.compliant[r][mark] = value
}

func (c *contents) results(key objectKey, r *record) []reportResult {
	results := make([]reportResult, 0, len(r.findings))
	proof := c.seals.record(c.namespace, key, r).String()
	for _, f := range r.findings {
		properties := map[string]string{
			propertyResource: key.resource.String(), propertyOutcome: string(f.outcome), propertyMode: string(f.mode),
			propertyPassed: strconv.Itoa(r.passed), propertySeal: proof,
		}
		if r.attempts > 0 {
			properties[propertyAttempts] = strconv.Itoa(r.attempts)
		}
		if r.question != (seal{}) {
			properties[propertyFingerprint] = r.question.String()
		}
		if r.redacted != "" {
			properties[propertyRedacted] = r.redacted
		}
		if r.outdated || f.retried != 0 {
			properties[propertyOutdated] = propertyTrue
		}
		result := reportResult{
			Source: reportSource, Policy: f.rule, Severity: string(f.severity), Result: resultFail, Scored: true, Message: f.message,
			Timestamp:  reportTime{Seconds: f.seconds},
			Resources:  []reportResource{{r.apiVersion, r.kind, c.namespace, key.name, r.uid}},
			Properties: properties,
		}
		if f.isError() {
			result.Result = resultError
		} else if strings.HasPrefix(f.message, modelPrefix) { // not if the engine judges without an LLM
			properties[propertyWrittenBy] = writtenByModel
		}
		if f.unanswered() {
			properties[propertyReason] = f.reason
		}
		if f.retried != 0 {
			properties[propertyRetried] = strconv.FormatInt(f.retried, 10)
		}
		results = append(results, result)
	}
	return results
}

// reports spreads the contents over count reports. An object always goes into the same
// one, so that a change affects one report and not all that follow. largest is the size
// of the fullest report, without those that a single object fills.
//
// verified leaves out of the summary what this audit didn't see to comply, for example
// because its kind can't be read.
func (c *contents) reports(count int, verified bool) (reports []*policyReport, largest int, err error) {
	sizes, objects := make([]int, count), make([]int, count)
	marks := make([]map[string][]byte, count)
	for i := range count {
		reports = append(reports, emptyReport(c.namespace, i))
		marks[i] = map[string][]byte{}
	}
	add := func(key objectKey, results []reportResult) (*policyReport, error) {
		encoded, err := json.Marshal(results)
		if err != nil {
			return nil, err
		}
		i := reportOf(key, count)
		sizes[i] += len(encoded)
		objects[i]++
		reports[i].Results = append(reports[i].Results, results...)
		return reports[i], nil
	}

	for _, key := range slices.SortedFunc(maps.Keys(c.findings), compareKeys) {
		r := c.findings[key]
		results := c.results(key, r)
		report, err := add(key, results)
		if err != nil {
			return nil, 0, err
		}
		if !r.outdated && (r.seen || !verified) {
			report.Summary.Pass += int64(r.passed)
		}
		for _, result := range results {
			if result.Result == resultFail {
				report.Summary.Fail++
			} else {
				report.Summary.Error++
			}
		}
	}
	for _, key := range slices.SortedFunc(maps.Keys(c.skipped), compareKeys) {
		results := c.skippedResults(key, c.skipped[key])
		report, err := add(key, results)
		if err != nil {
			return nil, 0, err
		}
		report.Summary.Skip += int64(len(results))
	}
	for _, resource := range slices.SortedFunc(maps.Keys(c.compliant), compareResources) {
		name, known := resource.String(), c.compliant[resource]
		for _, mark := range slices.SortedFunc(maps.Keys(known), func(a, b seal) int { return bytes.Compare(a[:], b[:]) }) {
			i := int(binary.BigEndian.Uint32(mark[:4]) % uint32(count)) // it is as good as random
			if len(marks[i][name]) == 0 {
				sizes[i] += 2 * markNameBytes(resource)
			}
			sizes[i] += 2 * markBytes
			objects[i]++
			marks[i][name] = binary.BigEndian.AppendUint16(append(marks[i][name], mark[:]...), known[mark].rules)
			if known[mark].seen || !verified {
				reports[i].Summary.Pass += int64(known[mark].rules)
			}
		}
	}
	for i, report := range reports {
		if objects[i] > 1 {
			largest = max(largest, sizes[i])
		}
		if len(marks[i]) == 0 {
			continue
		}
		encoded, err := json.Marshal(sealedMarks{c.seals.marks(c.namespace, report.Metadata.Name, marks[i]).String(), marks[i]})
		if err != nil {
			return nil, 0, err
		}
		report.Metadata.Annotations = map[string]string{compliantAnnotation: string(encoded)}
	}
	return reports, largest, nil
}

// sealedMarks is the annotation. The values become base64.
type sealedMarks struct {
	Seal  string            `json:"seal"`
	Marks map[string][]byte `json:"marks"`
}

const (
	// markSize is a mark and the number of rules.
	markSize  = len(seal{}) + 2
	markBytes = (markSize + 2) / 3 * 4 // in base64
)

func markNameBytes(r schema.GroupResource) int { return len(r.String()) + len(`"":"==",`) }

func reportOf(key objectKey, count int) int {
	h := fnv.New32a()
	_, _ = h.Write([]byte(key.resource.String() + "/" + key.name))
	return int(h.Sum32() % uint32(count))
}

func emptyReport(namespace string, index int) *policyReport {
	r := &policyReport{APIVersion: reportVersion.String(), Kind: reportKind(namespace)}
	r.Metadata = reportMetadata{Name: nameOf(index), Namespace: namespace, Labels: map[string]string{managedByLabel: reportSource}}
	return r
}

func nameOf(index int) string {
	if index == 0 {
		return reportName
	}
	return fmt.Sprintf("%s-%d", reportName, index+1)
}

// indexOf returns false for names that audit doesn't use.
func indexOf(name string) (int, bool) {
	for i := range maxReports {
		if nameOf(i) == name {
			return i, true
		}
	}
	return 0, false
}

func reportKind(namespace string) string {
	if namespace == "" {
		return clusterReport
	}
	return namespacedReport
}

// read adds what a report says, as far as audit wrote it. The rest is ignored, and what
// it was about is judged again.
func (c *contents) read(r *policyReport) {
	c.readMarks(r)
	records, skipped := map[objectKey]*record{}, map[objectKey]*skippedObject{}
	proofs := map[objectKey]string{} // of records
	skippedProofs := map[objectKey]string{}
	for _, result := range r.Results {
		resource := result.Properties[propertyResource]
		if len(result.Resources) != 1 || resource == "" || result.Policy == "" {
			continue
		}
		key := objectKey{schema.ParseGroupResource(resource), result.Resources[0].Name}
		if result.Result == resultSkip {
			skippedProofs[key] = result.Properties[propertySeal]
			readSkipped(skipped, key, result)
		} else {
			proofs[key] = result.Properties[propertySeal]
			readFinding(records, key, result)
		}
	}
	for key, record := range records {
		proof, ok := parseSeal(proofs[key])
		// It can be in two reports if an audit ended while it spread them differently.
		if _, known := c.findings[key]; ok && !known && c.seals.record(c.namespace, key, record).equal(proof) {
			c.findings[key] = record
		}
	}
	for key, object := range skipped {
		if proof, ok := parseSeal(skippedProofs[key]); ok && c.seals.skipped(c.namespace, key, object).equal(proof) {
			c.skipped[key] = object
		}
	}
}

func (c *contents) readMarks(r *policyReport) {
	var sealed sealedMarks
	if json.Unmarshal([]byte(r.Metadata.Annotations[compliantAnnotation]), &sealed) != nil {
		return
	}
	proof, ok := parseSeal(sealed.Seal)
	if !ok || !c.seals.marks(c.namespace, r.Metadata.Name, sealed.Marks).equal(proof) {
		return
	}
	for name, data := range sealed.Marks {
		for mark := range slices.Chunk(data, markSize) {
			if len(mark) == markSize {
				c.addCompliant(schema.ParseGroupResource(name), seal(mark[:len(seal{})]),
					compliant{rules: binary.BigEndian.Uint16(mark[len(seal{}):])})
			}
		}
	}
}

func readFinding(records map[objectKey]*record, key objectKey, result reportResult) {
	r, properties := records[key], result.Properties
	if r == nil {
		object := result.Resources[0]
		r = &record{
			apiVersion: object.APIVersion, kind: object.Kind, uid: object.UID,
			redacted: properties[propertyRedacted],
		}
		r.question, _ = parseSeal(properties[propertyFingerprint])
		r.passed, _ = strconv.Atoi(properties[propertyPassed])
		r.attempts, _ = strconv.Atoi(properties[propertyAttempts])
		records[key] = r
	}
	retried, _ := strconv.ParseInt(properties[propertyRetried], 10, 64)
	r.outdated = r.outdated || retried == 0 && properties[propertyOutdated] == propertyTrue
	r.findings = append(r.findings, finding{
		rule: result.Policy, severity: policyv1alpha1.Severity(result.Severity),
		mode:    policyv1alpha1.RuleMode(properties[propertyMode]),
		outcome: judge.Outcome(properties[propertyOutcome]), reason: properties[propertyReason],
		message: result.Message, seconds: result.Timestamp.Seconds, retried: retried,
	})
}

func readSkipped(skipped map[objectKey]*skippedObject, key objectKey, result reportResult) {
	object := result.Resources[0]
	if skipped[key] == nil {
		skipped[key] = &skippedObject{apiVersion: object.APIVersion, kind: object.Kind, uid: object.UID}
	}
	skipped[key].rules = append(skipped[key].rules, skip{
		rule: result.Policy, severity: policyv1alpha1.Severity(result.Severity),
		mode:      policyv1alpha1.RuleMode(result.Properties[propertyMode]),
		exemption: result.Properties[propertyExemption], expires: result.Properties[propertyExpires],
		message: result.Message, seconds: result.Timestamp.Seconds,
	})
}

// redactedFields joins paths, up to a limit.
func redactedFields(paths []string) string {
	var out strings.Builder
	for i, path := range paths {
		if out.Len()+len(path) > maxRedactedBytes {
			fmt.Fprintf(&out, " and %d more", len(paths)-i)
			break
		}
		if i > 0 {
			out.WriteString(", ")
		}
		out.WriteString(path)
	}
	return out.String()
}
