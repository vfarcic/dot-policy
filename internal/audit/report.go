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
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"k8s.io/apimachinery/pkg/runtime/schema"

	policyv1alpha1 "github.com/vfarcic/dot-policy/api/v1alpha1"
	"github.com/vfarcic/dot-policy/internal/judge"
)

// The version that Kyverno writes by default and Policy Reporter reads. See the PRD.
var reportVersion = schema.GroupVersion{Group: "wgpolicyk8s.io", Version: "v1alpha2"}

const (
	namespacedReport = "PolicyReport"
	clusterReport    = "ClusterPolicyReport"

	reportName     = "dot-policy" // of the first one; the others get a number
	managedByLabel = "app.kubernetes.io/managed-by"
	reportSource   = "dot-policy"

	// compliantAnnotation remembers what complies, so that it isn't judged again: per
	// resource, in base64, a fingerprint and the number of rules for every object.
	compliantAnnotation = "policy.devopstoolkit.ai/compliant"

	// A report has to stay below what etcd accepts, 1.5 MiB by default, and its
	// annotations below 256 KiB. A single resource with very many violations can
	// exceed maxReportBytes and then has a report of its own.
	maxReportBytes    = 600 * 1024
	maxCompliantBytes = 200 * 1024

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
	propertyPassed      = "rulesPassed"
	propertyOutcome     = "outcome"
	propertyReason      = "reason"
	propertyAttempts    = "attempts"
	propertyWrittenBy   = "messageWrittenBy"
	propertyMode        = "mode"
	propertyRedacted    = "redactedFields"
	propertyOutdated    = "outdated"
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

// fingerprint is a shortened judge.Fingerprint. The zero value means none.
type fingerprint [16]byte

func shorten(f judge.Fingerprint) fingerprint { return fingerprint(f[:16]) }

// objectKey identifies an object in a namespace.
type objectKey struct {
	resource schema.GroupResource
	name     string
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
	reason   string // of a failure
	message  string
	seconds  int64 // when it was found
}

func (f finding) failed() bool { return f.outcome != judge.Violated }

// record is an object with findings.
type record struct {
	fingerprint fingerprint
	apiVersion  string
	kind        string
	uid         string
	passed      int // rules
	attempts    int // in a row without an answer
	redacted    string
	// outdated says that the object or the rules changed since.
	outdated bool
	findings []finding
	seen     bool // in this audit
}

func (r *record) failed() bool { return slices.ContainsFunc(r.findings, finding.failed) }

// compliant is an object that violates no rule.
type compliant struct {
	rules uint16
	seen  bool
}

// skippedObject is an object that rules aren't applied to because of an exemption. Every
// audit finds this out again, so it isn't needed to remember anything.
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

func (o *skippedObject) results(namespace string, key objectKey) []reportResult {
	results := make([]reportResult, 0, len(o.rules))
	for _, s := range o.rules {
		properties := map[string]string{
			propertyResource: key.resource.String(), propertyMode: string(s.mode), propertyExemption: s.exemption,
		}
		if s.expires != "" {
			properties[propertyExpires] = s.expires
		}
		results = append(results, reportResult{
			Source: reportSource, Policy: s.rule, Severity: string(s.severity), Result: resultSkip, Scored: false, Message: s.message,
			Timestamp:  reportTime{Seconds: s.seconds},
			Resources:  []reportResource{{o.apiVersion, o.kind, namespace, key.name, o.uid}},
			Properties: properties,
		})
	}
	return results
}

// contents is what the reports of one namespace say.
type contents struct {
	skipped   map[objectKey]*skippedObject
	findings  map[objectKey]*record
	compliant map[schema.GroupResource]map[fingerprint]compliant
}

func newContents() contents {
	return contents{skipped: map[objectKey]*skippedObject{}, findings: map[objectKey]*record{}, compliant: map[schema.GroupResource]map[fingerprint]compliant{}}
}

func (c contents) addCompliant(r schema.GroupResource, f fingerprint, value compliant) {
	if c.compliant[r] == nil {
		c.compliant[r] = map[fingerprint]compliant{}
	}
	c.compliant[r][f] = value
}

func (c contents) results(namespace string, key objectKey, r *record) []reportResult {
	results := make([]reportResult, 0, len(r.findings))
	for _, f := range r.findings {
		properties := map[string]string{
			propertyResource: key.resource.String(), propertyOutcome: string(f.outcome), propertyMode: string(f.mode),
			propertyPassed: strconv.Itoa(r.passed),
		}
		if r.fingerprint != (fingerprint{}) {
			properties[propertyFingerprint] = hex.EncodeToString(r.fingerprint[:])
		}
		if r.redacted != "" {
			properties[propertyRedacted] = r.redacted
		}
		if r.outdated {
			properties[propertyOutdated] = propertyTrue
		}
		result := reportResult{
			Source: reportSource, Policy: f.rule, Severity: string(f.severity), Result: resultFail, Scored: true, Message: f.message,
			Timestamp:  reportTime{Seconds: f.seconds},
			Resources:  []reportResource{{r.apiVersion, r.kind, namespace, key.name, r.uid}},
			Properties: properties,
		}
		if f.failed() {
			result.Result = resultError
			properties[propertyReason] = f.reason
			properties[propertyAttempts] = strconv.Itoa(r.attempts)
		} else {
			properties[propertyWrittenBy] = writtenByModel
		}
		results = append(results, result)
	}
	return results
}

// reports returns the reports of a namespace, or of cluster-scoped objects if it is
// empty. The order never changes without a reason, so that unchanged reports aren't
// written again.
func (c contents) reports(namespace string) ([]*policyReport, error) {
	var reports []*policyReport
	var current *policyReport
	var bytesLeft, compliantLeft int
	marks := map[string][]byte{} // of the current report
	finish := func() error {
		if current == nil || len(marks) == 0 {
			return nil
		}
		encoded, err := json.Marshal(marks) // []byte becomes base64
		current.Metadata.Annotations = map[string]string{compliantAnnotation: string(encoded)}
		marks = map[string][]byte{}
		return err
	}
	next := func() error {
		if err := finish(); err != nil {
			return err
		}
		current = emptyReport(namespace, len(reports))
		reports = append(reports, current)
		bytesLeft, compliantLeft = maxReportBytes, maxCompliantBytes
		return nil
	}

	add := func(results []reportResult) error {
		encoded, err := json.Marshal(results)
		if err != nil {
			return err
		}
		if current == nil || len(current.Results) > 0 && len(encoded) > bytesLeft {
			if err := next(); err != nil {
				return err
			}
		}
		bytesLeft -= len(encoded)
		current.Results = append(current.Results, results...)
		return nil
	}

	for _, key := range slices.SortedFunc(maps.Keys(c.findings), compareKeys) {
		r := c.findings[key]
		results := c.results(namespace, key, r)
		if err := add(results); err != nil {
			return nil, err
		}
		current.Summary.Pass += int64(r.passed)
		for _, result := range results {
			if result.Result == resultFail {
				current.Summary.Fail++
			} else {
				current.Summary.Error++
			}
		}
	}

	for _, key := range slices.SortedFunc(maps.Keys(c.skipped), compareKeys) {
		results := c.skipped[key].results(namespace, key)
		if err := add(results); err != nil {
			return nil, err
		}
		current.Summary.Skip += int64(len(results))
	}

	// The resources' names can take more than the marks if there are many kinds with
	// few objects each.
	const markBytes = (markSize + 2) / 3 * 4
	for _, resource := range slices.SortedFunc(maps.Keys(c.compliant), compareResources) {
		name, objects := resource.String(), c.compliant[resource]
		fingerprints := slices.SortedFunc(maps.Keys(objects), func(a, b fingerprint) int { return bytes.Compare(a[:], b[:]) })
		for _, f := range fingerprints {
			needed := markBytes
			if len(marks[name]) == 0 {
				needed += len(name) + len(`"":"==",`)
			}
			if current == nil || needed > min(bytesLeft, compliantLeft) {
				if err := next(); err != nil {
					return nil, err
				}
				needed = markBytes + len(name) + len(`"":"==",`)
			}
			bytesLeft, compliantLeft = bytesLeft-needed, compliantLeft-needed
			marks[name] = binary.BigEndian.AppendUint16(append(marks[name], f[:]...), objects[f].rules)
			current.Summary.Pass += int64(objects[f].rules)
		}
	}
	return reports, finish()
}

// markSize is a fingerprint and the number of rules.
const markSize = len(fingerprint{}) + 2

func emptyReport(namespace string, index int) *policyReport {
	r := &policyReport{APIVersion: reportVersion.String(), Kind: reportKind(namespace)}
	r.Metadata = reportMetadata{Name: reportName, Namespace: namespace, Labels: map[string]string{managedByLabel: reportSource}}
	if index > 0 {
		r.Metadata.Name = fmt.Sprintf("%s-%d", reportName, index+1)
	}
	return r
}

func reportKind(namespace string) string {
	if namespace == "" {
		return clusterReport
	}
	return namespacedReport
}

// read adds what a report says. It ignores what it doesn't understand, which is then
// judged again.
func (c contents) read(r *policyReport) {
	var marks map[string][]byte
	if json.Unmarshal([]byte(r.Metadata.Annotations[compliantAnnotation]), &marks) == nil {
		for name, data := range marks {
			for mark := range slices.Chunk(data, markSize) {
				if len(mark) == markSize {
					c.addCompliant(schema.ParseGroupResource(name), fingerprint(mark[:len(fingerprint{})]),
						compliant{rules: binary.BigEndian.Uint16(mark[len(fingerprint{}):])})
				}
			}
		}
	}
	for _, result := range r.Results {
		c.readResult(result)
	}
}

func (c contents) readResult(result reportResult) {
	resource := result.Properties[propertyResource]
	if len(result.Resources) != 1 || resource == "" || result.Policy == "" {
		return
	}
	object := result.Resources[0]
	if result.Result == resultSkip {
		c.readSkipped(result)
		return
	}
	r := &record{
		apiVersion: object.APIVersion, kind: object.Kind, uid: object.UID,
		redacted: result.Properties[propertyRedacted], outdated: result.Properties[propertyOutdated] == propertyTrue,
	}
	if f, err := hex.DecodeString(result.Properties[propertyFingerprint]); err == nil && len(f) == len(r.fingerprint) {
		r.fingerprint = fingerprint(f)
	}
	r.passed, _ = strconv.Atoi(result.Properties[propertyPassed])
	r.attempts, _ = strconv.Atoi(result.Properties[propertyAttempts])
	key := objectKey{schema.ParseGroupResource(resource), object.Name}
	if known, ok := c.findings[key]; !ok {
		c.findings[key] = r
	} else if known.fingerprint != r.fingerprint {
		return // left from an audit that ended while it wrote several reports
	}
	known := c.findings[key]
	known.attempts = max(known.attempts, r.attempts)
	if slices.ContainsFunc(known.findings, func(f finding) bool { return f.rule == result.Policy }) {
		return
	}
	known.findings = append(known.findings, finding{
		rule: result.Policy, severity: policyv1alpha1.Severity(result.Severity),
		mode:    policyv1alpha1.RuleMode(result.Properties[propertyMode]),
		outcome: judge.Outcome(result.Properties[propertyOutcome]), reason: result.Properties[propertyReason],
		message: result.Message, seconds: result.Timestamp.Seconds,
	})
}

func (c contents) readSkipped(result reportResult) {
	object := result.Resources[0]
	key := objectKey{schema.ParseGroupResource(result.Properties[propertyResource]), object.Name}
	if c.skipped[key] == nil {
		c.skipped[key] = &skippedObject{apiVersion: object.APIVersion, kind: object.Kind, uid: object.UID}
	}
	c.skipped[key].rules = append(c.skipped[key].rules, skip{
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
