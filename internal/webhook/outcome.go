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
	"github.com/vfarcic/dot-policy/internal/judge"
)

// This file is the only place that decides who is to blame when a manifest wasn't
// judged. Outages admit, authors don't: what the author of a request can cause has to
// deny, whatever onJudgeFailure says, or it would be a way around the rules.
//
// Without a judgment, a manifest is admitted only if there is evidence of an outage that
// its author can't have produced. That is one of two things:
//   - a judge that was asked about this manifest failed, by itself and with all the time it
//     is ever given
//   - the request had to wait because the decision model didn't answer others. See
//     judge.Failure.ProvesOutage for what counts.
//
// That time ran out is no evidence, and neither is that a provider's quota is used up:
// whoever sends enough manifests can cause it. TestOutcomes has every way in which a judgment can end,
// and fails when there is a new one. TestGenerated tries sequences of requests.

// verdictKind is what a verdict means for a request.
type verdictKind int

const (
	// authorsFault denies: the author may have caused that there is no answer. It is the
	// zero value, so it is what everything unknown means.
	authorsFault verdictKind = iota
	complies
	violates
	tooBigToJudge
	// tooLittleTime denies: the client's timeout was too short for the judges.
	tooLittleTime
	// busy denies: other manifests took the time, the author's own or everybody's.
	busy
	// limited denies: the quota at a provider is used up, by the author or by others.
	limited
	// abandoned denies: nobody waits for the answer.
	abandoned
	// outage leaves it to the rule's onJudgeFailure.
	outage
)

// circumstances are what the engine doesn't know about a judgment.
type circumstances struct {
	// shortTimeout says that the client left less time than the judges may need.
	shortTimeout bool
	// judgesAreDown says that the request had to wait because the judges don't answer.
	judgesAreDown bool
}

// isUnanswered reports whether a judgment shouldn't count against its author's share. One that
// ends in a rate limit counts: providers may count what they refuse, so whoever sends again at
// once, without any limit of their own, would keep the quota used up for everybody.
func isUnanswered(v judge.Verdict) bool {
	kind := kindOf(v, circumstances{})
	return kind == outage || kind == busy
}

func kindOf(v judge.Verdict, c circumstances) verdictKind {
	switch v.Outcome {
	case judge.Passed, judge.Overturned:
		return complies
	case judge.Violated:
		return violates
	case judge.ManifestTooBig:
		return tooBigToJudge
	case judge.RulesTooBig: // those who write rules cause it
		return outage
	case judge.CouldNotJudge:
		return kindOfFailure(v.Failure, c)
	}
	return authorsFault
}

func kindOfFailure(f judge.Failure, c circumstances) verdictKind {
	switch f.Reason {
	case judge.ReasonTimeout:
		// A judge that had all the time it is ever given is slow or down. For the LLM this
		// is choice 5 in the PRD's list for the user, because a manifest that needs a lot of
		// reasoning can cause it too: see "When a judge can't answer" there. To deny instead,
		// return authorsFault for judge.ComponentLLM here.
		switch {
		case !f.Interrupted:
			return outage
		case c.shortTimeout:
			return tooLittleTime
		case c.judgesAreDown:
			return outage
		}
		return busy
	case judge.ReasonCanceled:
		return abandoned
	case judge.ReasonRateLimited:
		return limited
	case judge.ReasonUnavailable, judge.ReasonRejected, judge.ReasonRulesTooBig:
		return outage
	case judge.ReasonManifestTooBig:
		return tooBigToJudge
	case judge.ReasonInvalidAnswer:
		// The LLM writes text, which a manifest can influence. The decision model doesn't.
		if f.Component == judge.ComponentDecisionModel {
			return outage
		}
	case judge.ReasonRefused, judge.ReasonCutOff, judge.ReasonInternal:
	}
	return authorsFault
}
