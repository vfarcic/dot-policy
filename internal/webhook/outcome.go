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
	"errors"
	"fmt"

	"github.com/vfarcic/dot-policy/internal/judge"
	"github.com/vfarcic/dot-policy/internal/metrics"
)

// This file is the only place that decides what a verdict means for a request. By default,
// only a violation that the judges found rejects a manifest. Whatever else happens, it is
// admitted with a warning, also if its author caused it. Rules with onJudgeFailure: Block
// reject whatever couldn't be judged, for every reason there is.
//
// TestOutcomes has every way in which a judgment can end, and fails when there is a new one.
// TestGenerated tries sequences of requests.

// cause is why a manifest wasn't judged by a rule. The zero value means that it was.
type cause struct {
	reason metrics.AdmissionReason
	// text is for users. It has neither the manifest nor details that only operators need.
	text string
}

var (
	tooMany = cause{metrics.AdmissionTooMany,
		"the judges didn't get to it in time, because they are slow or too many manifests, yours or those of others, are waiting"}
	tooShort  = cause{metrics.AdmissionTooShort, "the client's timeout is too short for the judges"}
	canceled  = cause{metrics.AdmissionCanceled, "the request was canceled"}
	tooDeep   = cause{metrics.AdmissionTooBig, "its fields are nested too deeply"}
	noJudges  = cause{metrics.AdmissionUnjudged, "dot-policy has no judges"}
	mistake   = cause{metrics.AdmissionError, "dot-policy failed"}
	malformed = cause{metrics.AdmissionUnreadable, "it couldn't be read"}
)

func tooBig(text string) cause { return cause{metrics.AdmissionTooBig, text} }

// unreadable is for a request that can't be read.
func unreadable(err error) cause {
	if errors.Is(err, errBodyTooBig) {
		return tooBig(fmt.Sprintf("the request is too big to judge: the limit is %d MiB", maxBody>>20))
	}
	return malformed
}

// kind is what a verdict means.
type kind int

const (
	// unjudged is the zero value, so it is what everything unknown means.
	unjudged kind = iota
	complies
	violates
)

func kindOf(o judge.Outcome) kind {
	switch o {
	case judge.Passed, judge.Overturned:
		return complies
	case judge.Violated:
		return violates
	case judge.CouldNotJudge, judge.ManifestTooBig, judge.RulesTooBig:
	}
	return unjudged
}

// causeOf returns why there is no answer in a verdict. shortTimeout says that the client left
// less time than the judges may need.
func causeOf(v judge.Verdict, shortTimeout bool) cause {
	f := v.Failure
	switch f.Reason {
	case judge.ReasonManifestTooBig:
		return tooBig(f.Message)
	case judge.ReasonRulesTooBig:
		return cause{metrics.AdmissionRulesTooBig, f.Message}
	case judge.ReasonCanceled:
		return canceled
	case judge.ReasonRateLimited:
		return cause{metrics.AdmissionRateLimited, fmt.Sprintf("the rate limit of the %s is reached", f.Component)}
	case judge.ReasonTimeout:
		switch {
		case !f.Interrupted: // it had all the time that a judge is ever given
		case shortTimeout:
			return tooShort
		default:
			return tooMany
		}
	case judge.ReasonInvalidAnswer:
		if f.Component != judge.ComponentDecisionModel {
			return unusable(f)
		}
	case judge.ReasonRefused, judge.ReasonCutOff:
		return unusable(f)
	case judge.ReasonUnavailable, judge.ReasonRejected:
	default: // judge.ReasonInternal, and what nobody knows
		return mistake
	}
	return cause{metrics.AdmissionUnjudged, fmt.Sprintf("the %s didn't answer (%s)", f.Component, f.Reason)}
}

// unusable is for an answer that something in the manifest can have caused.
func unusable(f judge.Failure) cause {
	return cause{metrics.AdmissionUnreviewable, fmt.Sprintf("the %s gave no usable answer (%s)", f.Component, f.Reason)}
}

// isFree reports whether a judgment shouldn't count against its author's share, because there
// was an outage. One that ends in a rate limit counts: providers may count what they refuse,
// so whoever sends again at once, without any limit of their own, would keep the quota used up
// for everybody.
func isFree(v judge.Verdict) bool {
	if kindOf(v.Outcome) != unjudged {
		return false
	}
	reason := causeOf(v, false).reason
	return reason == metrics.AdmissionUnjudged || reason == metrics.AdmissionTooMany || reason == metrics.AdmissionRulesTooBig
}
