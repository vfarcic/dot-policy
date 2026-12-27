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

package redact

import (
	"encoding/base64"
	"regexp"
	"strings"
)

var (
	privateKey = regexp.MustCompile(
		`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|\z)`)
	awsKeyID = regexp.MustCompile(`\b(?:AKIA|ASIA)[A-Z0-9]{16}\b`)
	jwt      = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}(?:\.[A-Za-z0-9_-]*)?`)
	// The run is matched whole and its length checked, because RE2 can't look around.
	base64Run   = regexp.MustCompile(`[A-Za-z0-9/+]{40,}={0,2}`)
	urlPassword = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.-]*://[^\s/:@"']*:)([^\s/@"']+)(@)`)
	bearer      = regexp.MustCompile(`(?i)\b((?:bearer|basic)[ \t]+)([A-Za-z0-9._~+/=-]{16,})()`)
	// assignment finds password=x, "password": "x" and password: x in text.
	assignment = regexp.MustCompile(`(?i)([a-z0-9_.-]*(?:pass|pwd|token|secret|credential|key|connection[_-]?string)[a-z0-9_-]*)` +
		`(["']?[ \t]*=[ \t]*|["']?[ \t]*:[ \t]+|["'][ \t]*:)` +
		`("[^"\n]*"|'[^'\n]*'|[^\s"',;&}]+)`)
)

// redactFormats redacts what looks like a secret whatever the field is called.
// Only the secret is replaced, not the text around it.
func redactFormats(s string, record func(any)) string {
	whole := func(match string) string {
		record(match)
		return Marker
	}
	s = privateKey.ReplaceAllStringFunc(s, whole)
	s = base64Run.ReplaceAllStringFunc(s, func(run string) string {
		if len(run) == 40 && looksRandom(run) || encodesPrivateKey(run) {
			return whole(run)
		}
		return run
	})
	s = awsKeyID.ReplaceAllStringFunc(s, whole)
	s = jwt.ReplaceAllStringFunc(s, whole)
	for _, pattern := range []*regexp.Regexp{urlPassword, bearer} {
		s = replaceMiddle(pattern, s, record)
	}
	return assignment.ReplaceAllStringFunc(s, func(match string) string {
		groups := assignment.FindStringSubmatch(match)
		value := strings.Trim(groups[3], `"'`)
		switch strings.ToLower(value) {
		case "", "true", "false", "null", "|", ">", "|-", ">-", Marker:
			return match
		}
		if classify(groups[1]) == notSensitive {
			return match
		}
		record(value)
		return groups[1] + groups[2] + strings.Replace(groups[3], value, Marker, 1)
	})
}

// replaceMiddle replaces the pattern's second group and keeps the first and third.
func replaceMiddle(pattern *regexp.Regexp, s string, record func(any)) string {
	return pattern.ReplaceAllStringFunc(s, func(match string) string {
		groups := pattern.FindStringSubmatch(match)
		if groups[2] != Marker {
			record(groups[2])
		}
		return groups[1] + Marker + groups[3]
	})
}

// looksRandom tells an AWS secret access key, which is 40 characters of base64,
// from a hexadecimal digest or a path of the same length.
func looksRandom(s string) bool {
	return strings.ContainsAny(s, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") &&
		strings.ContainsAny(s, "abcdefghijklmnopqrstuvwxyz") &&
		strings.ContainsAny(s, "0123456789")
}

// encodesPrivateKey recognizes a base64-encoded PEM private key by its first line.
func encodesPrivateKey(s string) bool {
	if !strings.HasPrefix(s, "LS0tLS1CRUdJTi") { // "-----BEGIN "
		return false
	}
	head, err := base64.StdEncoding.DecodeString(s[:40])
	return err == nil && strings.Contains(string(head)+"-", "PRIVATE")
}
