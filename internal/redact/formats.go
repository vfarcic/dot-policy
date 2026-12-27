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
	"regexp"
	"strings"
)

const sensitiveName = `[a-z0-9_.-]*(?:pass|pwd|token|secret|credential|key|connection[_-]?string)[a-z0-9_-]*`

// format is a pattern for secrets.
type format struct {
	// hint is in every match, whatever the case. It is cheaper to look for.
	hint    string
	pattern *regexp.Regexp
	// group is the part of a match that is secret.
	group int
	// accept decides about a match, if it isn't nil. secret is its group.
	accept func(secret string) bool
}

var formats = []format{
	// AWS key IDs and secret keys. The run is matched whole and its length checked,
	// because RE2 can't look around.
	{pattern: regexp.MustCompile(`\b(?:AKIA|ASIA)[A-Z0-9]{16}\b`), hint: "IA"},
	{pattern: regexp.MustCompile(`([A-Za-z0-9/+]{40,})={0,2}`), group: 1, accept: func(run string) bool {
		return len(run) == 40 && looksRandom(run)
	}},
	// JWTs
	{pattern: regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}(?:\.[A-Za-z0-9_-]*)?`), hint: "eyJ"},
	// Tokens with a prefix that nothing else has.
	{pattern: regexp.MustCompile(`\b(?:` + strings.Join([]string{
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
	}, "|") + `)`)},
	// What OpenAI, Anthropic and others use. A resource name can start the same way.
	{pattern: regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{20,}`), hint: "sk-", accept: looksRandom},
	{pattern: regexp.MustCompile(`(?i)\b(?:bearer|basic)[ \t]+([A-Za-z0-9._~+/=-]{16,})`), group: 1},
}

var (
	// flagValue finds --password x in a command line.
	flagValue = regexp.MustCompile("(?i)(?:^|[\\s\"'`(=])(--?" + sensitiveName + `)(?:[ \t]|\\\r?\n)+` +
		`("[^"\n]*"|'[^'\n]*'|[^\s"',;&|)\\-][^\s"',;&|)]*)`)
	// assignment finds password=x, "password": "x" and password: x in text.
	assignment = regexp.MustCompile(`(?i)(` + sensitiveName + `)` +
		`(?:["']?[ \t]*=[ \t]*|["']?[ \t]*:[ \t]+|["'][ \t]*:)` +
		`("[^"\n]*"|'[^'\n]*'|[^\s"',;&}]+)`)
	urlPrefix   = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]*$`)
	portAndPath = regexp.MustCompile(`^[0-9]{1,5}[/,?#]`)

	// Escapes in text that isn't parsed. Their backslashes may be escaped too.
	escapedLineBreak = regexp.MustCompile(`\\+(?:[nr]|u000[aAdD])`)
	escapedCharacter = regexp.MustCompile(`\\+(?:[nrtbf]|u[0-9a-fA-F]{4})`)
)

// formats finds what looks like a secret whatever the field is called. Only the
// secret is returned, not the text around it. commands says whether to look for
// flags: in text written by a person or a model, the word after a flag's name is
// seldom its value.
func (f *finder) formats(s string, commands bool) []span {
	spans := f.privateKeys(s)
	hide := func(start, end int) {
		if secret := s[start:end]; secret != "" && secret != Marker {
			f.found(secret)
			spans = append(spans, span{start, end})
		}
	}
	// The letter of an escape isn't part of what follows it.
	unescaped := f.blank(escapedCharacter, s)
	for _, format := range formats {
		if !strings.Contains(s, format.hint) {
			continue
		}
		for _, at := range f.matches(format.pattern, unescaped) {
			start, end := at[2*format.group], at[2*format.group+1]
			if format.accept == nil || format.accept(s[start:end]) {
				hide(start, end)
			}
		}
	}
	// What is assigned ends with its line, as it does once the text is parsed. Other
	// escapes can be part of a value.
	lines := f.blank(escapedLineBreak, s)
	if f.work.spend(len(s)) {
		for _, password := range urlPasswords(lines) {
			hide(password.start, password.end)
		}
	}
	if commands {
		for _, at := range f.matches(flagValue, lines) {
			value := assigned(s, at[4], at[5])
			if isSecretFlag(s[at[2]:at[3]]) && hasLetterOrDigit(s[value.start:value.end]) {
				hide(value.start, value.end)
			}
		}
	}
	for _, at := range f.matches(assignment, lines) {
		if classify(s[at[2]:at[3]]) != notSensitive {
			value := assigned(s, at[4], at[5])
			hide(value.start, value.end)
		}
	}
	return spans
}

// blank returns s with white space in place of the escapes. Positions stay the same.
// The white space is one that a value in quotes may contain, unlike a line break.
func (f *finder) blank(escapes *regexp.Regexp, s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	text := []byte(s)
	for _, at := range f.matches(escapes, s) {
		for i := at[0]; i < at[1]; i++ {
			text[i] = '\f'
		}
	}
	return string(text)
}

// matches returns the positions of the pattern's matches and groups. RE2 needs
// time proportional to the text.
func (f *finder) matches(pattern *regexp.Regexp, s string) [][]int {
	if !f.work.spend(len(s)) {
		return nil
	}
	return pattern.FindAllStringSubmatchIndex(s, -1)
}

// assigned returns the part of an assigned value that is secret, without quotes. It
// is empty if the value says nothing, or if it starts an object or a list.
func assigned(s string, start, end int) span {
	value := s[start:end]
	if quote := value[0]; (quote == '"' || quote == '\'') && len(value) > 1 {
		start, end = start+1, end-1
	} else {
		value = strings.TrimLeft(value, "{[(")
		start = end - len(value)
		if start > 0 && strings.ContainsRune("{[(", rune(s[start-1])) && strings.HasSuffix(value, ":") {
			return span{}
		}
		// A backslash belongs to the quote that follows.
		end = start + len(strings.TrimRight(value, `\`))
	}
	switch strings.ToLower(s[start:end]) {
	case "true", "false", "null", "|", ">", "|-", ">-":
		return span{}
	}
	return span{start, end}
}

// urlPasswords finds the passwords in URLs such as https://user:password@host,
// also those with a slash that should have been escaped. It reads the text once.
func urlPasswords(s string) []span {
	var spans []span
	for start := 0; start < len(s); {
		size := strings.IndexAny(s[start:], " \t\r\n\v\f\"'@")
		if size < 0 {
			break
		}
		end := start + size
		if s[end] == '@' {
			if password, ok := urlPassword(s[start:end]); ok {
				from := end - len(password)
				// The password goes on to the last "@" before the host. Most programs
				// read it that way, so what is hidden isn't the host they connect to.
				for {
					size := strings.IndexAny(s[end+1:], "@/?#,;&|()[]{}<>\\`\"' \t\r\n\v\f")
					if size < 0 || s[end+1+size] != '@' {
						break
					}
					end += 1 + size
				}
				spans = append(spans, span{from, end})
			}
		}
		start = end + 1
	}
	return spans
}

// urlPassword returns the password at the end of text, which is followed by "@".
func urlPassword(text string) (string, bool) {
	// The last URL counts: what comes before it are other URLs, with their hosts.
	at := strings.LastIndex(text, "://")
	if at < 0 || !urlPrefix.MatchString(text[max(at-20, 0):at]) {
		return "", false
	}
	user, password, ok := strings.Cut(text[at+len("://"):], ":")
	if !ok || strings.Contains(user, "/") || strings.HasPrefix(user, "[") { // an IPv6 address
		return "", false
	}
	// In "host:8080/a@b", there is a port and a path.
	if strings.Contains(password, "/") && (portAndPath.MatchString(password) || strings.ContainsAny(password, "<>")) {
		return "", false
	}
	return password, true
}

// looksRandom tells random letters and digits, such as an AWS secret access key,
// from a word, a hexadecimal digest or most paths.
func looksRandom(s string) bool {
	return hasBothCases(s) && strings.ContainsAny(s, "0123456789")
}

func hasBothCases(s string) bool {
	return strings.ContainsAny(s, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") && strings.ContainsAny(s, "abcdefghijklmnopqrstuvwxyz")
}
