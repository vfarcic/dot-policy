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
// deny, whatever onJudgeFailure says, or it would be a way around the rules. TestOutcomes
// has every way in which a judgment can end, and fails when there is a new one.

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
	// overShare denies: the author's own manifests took the time.
	overShare
	// outage leaves it to the rule's onJudgeFailure.
	outage
)

// circumstances are what the engine doesn't know about a judgment.
type circumstances struct {
	// shortTimeout says that the client left less time than the judges may need.
	shortTimeout bool
	// queued says that too little time was left after the request waited for its author's
	// own share, although the judges answered.
	queued bool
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
		// is provisional, because a manifest that needs a lot of reasoning can cause it too:
		// see "When a judge can't answer" in the PRD. To deny instead, return authorsFault
		// for judge.ComponentLLM here.
		switch {
		case !f.Interrupted:
			return outage
		case c.shortTimeout:
			return tooLittleTime
		case c.queued:
			return overShare
		}
		return outage
	case judge.ReasonCanceled: // nobody waits for the answer
		return tooLittleTime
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
