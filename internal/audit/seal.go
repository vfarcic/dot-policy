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
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/vfarcic/dot-policy/internal/judge"
)

// seals prove that audit wrote something itself. Whoever can write reports can delete
// what they say, but can't make audit believe anything that no judge answered.
//
// Everything in the reports that audit relies on is sealed: a violation with all that
// was found about the object, and what complies with a mark that says so. A value that
// is published for one purpose is worthless for another one.
type seals struct{ key []byte }

// seal is a shortened keyed hash. The zero value means none.
type seal [16]byte

func (s seal) String() string { return hex.EncodeToString(s[:]) }

func parseSeal(text string) (s seal, ok bool) {
	data, err := hex.DecodeString(text)
	if err != nil || len(data) != len(s) {
		return s, false
	}
	return seal(data), true
}

func (s seal) equal(other seal) bool { return hmac.Equal(s[:], other[:]) }

func (s seals) sum(purpose string, values ...any) seal {
	mac := hmac.New(sha256.New, s.key)
	// Strings and numbers can always be encoded. Invalid UTF-8 becomes what it will be
	// when the API server returns it.
	_ = json.NewEncoder(mac).Encode([]any{purpose, values})
	return seal(mac.Sum(nil)[:len(seal{})])
}

// question identifies what the judges are asked about an object. Without the key it
// can't be used to check a guess about what the object contains.
func (s seals) question(f judge.Fingerprint) seal { return s.sum("question", hex.EncodeToString(f[:])) }

// complies is the mark of an object that was judged to comply with this number of
// rules, which are all that the question is about.
func (s seals) complies(namespace string, key objectKey, question seal, rules int) seal {
	return s.sum("complies", namespace, key.resource.String(), key.name, question.String(), rules)
}

// marks seals a report's list of marks, so that nobody can fill audit's memory with
// marks that mean nothing.
func (s seals) marks(namespace, report string, marks map[string][]byte) seal {
	return s.sum("marks", namespace, report, marks)
}

func (s seals) record(namespace string, key objectKey, r *record) seal {
	values := make([]any, 0, 7+6*len(r.findings))
	values = append(values, namespace, key.resource.String(), key.name, r.question.String(), r.passed, r.attempts, r.redacted)
	for _, f := range r.findings {
		values = append(values, f.rule, f.outcome, f.reason, f.message, f.seconds)
		if f.retried != 0 {
			values = append(values, f.retried)
		}
	}
	return s.sum("record", values...)
}

func (s seals) skipped(namespace string, key objectKey, o *skippedObject) seal {
	values := make([]any, 0, 3+5*len(o.rules))
	values = append(values, namespace, key.resource.String(), key.name)
	for _, skip := range o.rules {
		values = append(values, skip.rule, skip.exemption, skip.expires, skip.message, skip.seconds)
	}
	return s.sum("skipped", values...)
}

// objectKey identifies an object in a namespace.
type objectKey struct {
	resource schema.GroupResource
	name     string
}
