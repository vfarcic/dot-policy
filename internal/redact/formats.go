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

// keyBreak is what may separate the lines of a key: line breaks, also written as
// \n inside a string, and the comment sign of a key that is commented out.
const keyBreak = `(?:\s|\\[nr]|#)*`

var (
	privateKeyBegin = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----`)
	privateKeyEnd   = regexp.MustCompile(`^` + keyBreak + `-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----`)
	// encodedPEM is the start of any PEM block in base64: "-----BEGIN ".
	encodedPEM = regexp.MustCompile(`LS0tLS1CRUdJTi[A-Za-z0-9/+]{26,}={0,2}`)
	// pemHeaders are lines such as "Proc-Type: 4,ENCRYPTED" above the key.
	pemHeaders = regexp.MustCompile(`^(?:` + keyBreak + `[A-Za-z][A-Za-z-]{0,30}: [^\n\\]*){1,8}`)
	base64Only = regexp.MustCompile(`^[A-Za-z0-9+/=\s]*$`)
	keyLine    = regexp.MustCompile(`^` + keyBreak + `([A-Za-z0-9+/]+={0,2}|=[A-Za-z0-9+/]{4})`)
)

// minKeyMaterial is the shortest base64 text taken for a private key. The
// smallest real ones have 64 characters.
const minKeyMaterial = 40

// redactPrivateKeys redacts private keys in PEM format, and the same in base64.
//
// Only what looks like a key is redacted, whether or not there is an END line. A
// header proves nothing: in a comment it does nothing, and if it hid what follows,
// it would be a way to hide anything from the judges.
func redactPrivateKeys(s string, record func(any)) string {
	s = replaceKeys(privateKeyBegin, s, record, func(text string, begin int) (keep string, end int, lines []string) {
		headers := pemHeaders.FindString(text[begin:])
		start := begin + len(headers)
		if end, lines = keyMaterial(text[start:]); lines == nil {
			return Marker, begin, []string{text[:begin]} // the BEGIN line alone
		}
		end += start
		end += len(privateKeyEnd.FindString(text[end:]))
		if headers == "" {
			return Marker, end, lines
		}
		return Marker + headers + "\n" + Marker, end, lines
	})
	return replaceKeys(encodedPEM, s, record, func(text string, first int) (keep string, end int, lines []string) {
		if end, lines = keyMaterial(text); lines == nil {
			return text[:first], first, nil
		}
		if !encodesPrivateKey(strings.Join(lines, "")) {
			// Skipping all of it avoids decoding the same lines again and again.
			return text[:end], end, nil
		}
		return Marker, end, lines
	})
}

// replaceKeys calls replace with the text from every match of start on, and the
// length of the match. replace returns what to put instead of the first end bytes
// of the text, and what is secret among them.
func replaceKeys(start *regexp.Regexp, s string, record func(any),
	replace func(text string, match int) (keep string, end int, lines []string)) string {
	at := start.FindStringIndex(s)
	if at == nil {
		return s
	}
	var out strings.Builder
	for ; at != nil; at = start.FindStringIndex(s) {
		out.WriteString(s[:at[0]])
		s = s[at[0]:]
		keep, end, lines := replace(s, at[1]-at[0])
		for _, line := range lines {
			record(line)
		}
		out.WriteString(keep)
		s = s[end:]
	}
	out.WriteString(s)
	return out.String()
}

// keyMaterial finds the lines of base64 at the start of s and returns where they
// end. lines is nil if they don't look like a key. As in every wrapped base64
// text, all lines have the same length, and only the last one can be shorter.
//
// Every line has to look random, or a word such as a region could hide below a
// fake key. The last line of a real key is therefore missed if it is a few
// characters long.
func keyMaterial(s string) (end int, lines []string) {
	total, width := 0, 0
	for last := false; ; {
		at := keyLine.FindStringSubmatchIndex(s[end:])
		if at == nil {
			break
		}
		line, after := s[end+at[2]:end+at[3]], s[end+at[3]:]
		if after != "" && !strings.ContainsRune(" \t\r\n\\\"'`,", rune(after[0])) && !strings.HasPrefix(after, "-----") {
			break // part of something else, such as "eu" in "eu-west-1"
		}
		checksum := width > 0 && line[0] == '=' // the last line of a PGP key
		if !checksum && (last || width > 0 && len(line) > width || !looksLikeKeyLine(line, width == 0)) {
			break
		}
		if width == 0 {
			width = len(line)
		}
		last = len(line) < width
		total += len(line)
		end += at[3]
		lines = append(lines, line)
		if checksum {
			break
		}
	}
	if total < minKeyMaterial {
		return 0, nil
	}
	return end, lines
}

func looksLikeKeyLine(line string, first bool) bool {
	if !first && strings.HasSuffix(line, "=") {
		return true
	}
	// A long line of random base64 sometimes has no digit.
	return looksRandom(line) || len(line) >= minKeyMaterial && looksRandom(line+"0")
}

// encodesPrivateKey reports whether base64 text holds a private key in PEM format.
func encodesPrivateKey(encoded string) bool {
	encoded = strings.TrimRight(encoded, "=")
	if len(encoded)%4 == 1 {
		encoded = encoded[:len(encoded)-1]
	}
	// What was decoded before an error counts too.
	decoded, _ := base64.RawStdEncoding.DecodeString(encoded)
	at := privateKeyBegin.FindIndex(decoded)
	if at == nil {
		return false
	}
	rest := string(decoded[at[1]:])
	_, lines := keyMaterial(rest[len(pemHeaders.FindString(rest)):])
	// Only the first line of a wrapped key is too short to tell.
	return lines != nil || len(rest) < minKeyMaterial && base64Only.MatchString(rest)
}

const sensitiveName = `[a-z0-9_.-]*(?:pass|pwd|token|secret|credential|key|connection[_-]?string)[a-z0-9_-]*`

var (
	awsKeyID = regexp.MustCompile(`\b(?:AKIA|ASIA)[A-Z0-9]{16}\b`)
	jwt      = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}(?:\.[A-Za-z0-9_-]*)?`)
	// knownToken lists tokens with a prefix that nothing else has.
	knownToken = regexp.MustCompile(`\b(?:` + strings.Join([]string{
		`gh[pousr]_[A-Za-z0-9]{36,}`, `github_pat_[A-Za-z0-9_]{22,}`, // GitHub
		`glpat-[A-Za-z0-9_-]{20,}`,       // GitLab
		`xox[abeoprs]-[A-Za-z0-9-]{10,}`, // Slack
		`xapp-[0-9]-[A-Za-z0-9-]{10,}`,
		`[rs]k_(?:live|test)_[A-Za-z0-9]{16,}`, // Stripe
		`AIza[A-Za-z0-9_-]{35}`,                // Google
		`npm_[A-Za-z0-9]{36}`,
		`pypi-[A-Za-z0-9_-]{50,}`,
		`hf_[A-Za-z0-9]{30,}`,                        // Hugging Face
		`dckr_pat_[A-Za-z0-9_-]{20,}`,                // Docker Hub
		`dop_v1_[a-f0-9]{64}`,                        // DigitalOcean
		`hv[bs]\.[A-Za-z0-9_-]{24,}`,                 // Vault
		`SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}`, // SendGrid
	}, "|") + `)`)
	// skToken is what OpenAI, Anthropic and others use. A resource name can start
	// the same way, so it also has to look random.
	skToken = regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{20,}`)
	// The run is matched whole and its length checked, because RE2 can't look around.
	base64Run   = regexp.MustCompile(`[A-Za-z0-9/+]{40,}={0,2}`)
	urlPassword = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.-]*://[^\s/:@"']*:)([^\s/@"']+)(@)`)
	// urlPasswordSlash finds passwords with a slash that should have been escaped.
	// "host:8080/a@b" looks the same, so portAndPath is excluded.
	urlPasswordSlash = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.-]*://[^\s/:@"']*:)([^\s@"'<>]+)(@)`)
	portAndPath      = regexp.MustCompile(`^[0-9]{1,5}/`)
	bearer           = regexp.MustCompile(`(?i)\b((?:bearer|basic)[ \t]+)([A-Za-z0-9._~+/=-]{16,})()`)
	// flagValue finds --password x in a command line.
	flagValue = regexp.MustCompile("(?i)((?:^|[\\s\"'`(=])--?)(" + sensitiveName + `)((?:[ \t]|\\\r?\n)+)` +
		`("[^"\n]*"|'[^'\n]*'|[^\s"',;&|)\\-][^\s"',;&|)]*)`)
	// assignment finds password=x, "password": "x" and password: x in text.
	assignment = regexp.MustCompile(`(?i)()(` + sensitiveName + `)` +
		`(["']?[ \t]*=[ \t]*|["']?[ \t]*:[ \t]+|["'][ \t]*:)` +
		`("[^"\n]*"|'[^'\n]*'|[^\s"',;&}]+)`)
)

// redactFormats redacts what looks like a secret whatever the field is called.
// Only the secret is replaced, not the text around it.
func redactFormats(s string, record func(any)) string {
	return redactProse(redactNamed(flagValue, s, record), record)
}

// redactProse is redactFormats for text written by a person or a model, where the
// word after a flag's name is seldom its value.
func redactProse(s string, record func(any)) string {
	whole := func(match string) string {
		record(match)
		return Marker
	}
	s = redactPrivateKeys(s, record)
	s = base64Run.ReplaceAllStringFunc(s, func(run string) string {
		if len(run) == 40 && looksRandom(run) {
			return whole(run)
		}
		return run
	})
	for _, pattern := range []*regexp.Regexp{awsKeyID, jwt, knownToken} {
		s = pattern.ReplaceAllStringFunc(s, whole)
	}
	s = skToken.ReplaceAllStringFunc(s, func(token string) string {
		if looksRandom(token) {
			return whole(token)
		}
		return token
	})
	for _, pattern := range []*regexp.Regexp{urlPassword, urlPasswordSlash, bearer} {
		s = replaceMiddle(pattern, s, record)
	}
	return redactNamed(assignment, s, record)
}

// redactNamed redacts the pattern's fourth group where its second one is a
// sensitive name.
func redactNamed(pattern *regexp.Regexp, s string, record func(any)) string {
	return pattern.ReplaceAllStringFunc(s, func(match string) string {
		groups := pattern.FindStringSubmatch(match)
		value := strings.Trim(groups[4], `"'`)
		switch strings.ToLower(value) {
		case "", "true", "false", "null", "|", ">", "|-", ">-", Marker:
			return match
		}
		if classify(groups[2]) == notSensitive {
			return match
		}
		record(value)
		return groups[1] + groups[2] + groups[3] + strings.Replace(groups[4], value, Marker, 1)
	})
}

// replaceMiddle replaces the pattern's second group and keeps the first and third.
func replaceMiddle(pattern *regexp.Regexp, s string, record func(any)) string {
	return pattern.ReplaceAllStringFunc(s, func(match string) string {
		groups := pattern.FindStringSubmatch(match)
		if groups[2] == Marker || pattern == urlPasswordSlash && portAndPath.MatchString(groups[2]) {
			return match
		}
		record(groups[2])
		return groups[1] + Marker + groups[3]
	})
}

// looksRandom tells random letters and digits, such as an AWS secret access key,
// from a word, a hexadecimal digest or most paths.
func looksRandom(s string) bool {
	return strings.ContainsAny(s, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") &&
		strings.ContainsAny(s, "abcdefghijklmnopqrstuvwxyz") &&
		strings.ContainsAny(s, "0123456789")
}
