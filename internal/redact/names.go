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
	"fmt"
	"iter"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

const (
	nameField  = "name"
	itemsField = "items"
)

type sensitivity int

const (
	notSensitive sensitivity = iota
	// weak names, such as token, also appear in fields that hold no secret.
	weak
	// strong names, such as password, make any value a secret.
	strong
)

var (
	// strongNames are matched anywhere in a name without its separators.
	strongNames = []string{
		"password", "passwd", "passphrase", "apikey", "secretkey", "privatekey", "accesskey",
		"signingkey", "credential", "clientsecret", "secretstring", "connectionstring",
	}
	// weakNames are matched at the end of a name without its separators.
	weakNames = []string{"token", "secret"}

	// harmlessEndings are the last words of names that describe a secret or point
	// to it instead of holding it, as in passwordSecretRef or tokenExpirationSeconds.
	harmlessEndings = []string{
		"ref", "refs", "reference", nameField, "names", "namespace", "selector", "file", "path", "policy", "length",
		"id", "ids", "arn", "type", "kind", "version", "seconds", "enabled", "expiration", "ttl", "url", "uri",
	}
	// referenceFields keep their value inside an object with a sensitive name, as
	// in "secret: {secretName: x, items: [{key: a, path: b}]}".
	referenceFields = []string{"group", "apiversion", "source", "optional", "audience", "operator", "user"}

	// besideKey are the fields that make a "key" next to them the name of an entry,
	// as in {name: db, key: password} and {key: a, path: b}. Alone, as in
	// "credentials: {key: x}", it is likely the secret itself.
	besideKey = []string{nameField, "secretname", "path"}

	pairNames  = []string{nameField, "key", "parametername"}
	pairValues = []string{"value", "values", "stringvalue", "parametervalue"}
)

// classify says whether a field, environment variable or flag with this name
// holds a secret.
func classify(name string) sensitivity {
	words := splitWords(name)
	if len(words) == 0 || slices.Contains(harmlessEndings, words[len(words)-1]) {
		return notSensitive
	}
	joined := strings.Join(words, "")
	if slices.ContainsFunc(strongNames, func(s string) bool { return strings.Contains(joined, s) }) {
		return strong
	}
	if last := words[len(words)-1]; last == "pass" || last == "pwd" {
		return strong
	}
	joined = strings.TrimSuffix(joined, "s")
	if slices.ContainsFunc(weakNames, func(s string) bool { return strings.HasSuffix(joined, s) }) {
		return weak
	}
	return notSensitive
}

// splitWords splits camelCase, snake_case, kebab-case and dotted names into
// lowercase words, without digits: "DB_PASSWORD_2" is [db password].
func splitWords(name string) []string {
	var words []string
	var word []rune
	flush := func() {
		if len(word) > 0 {
			words = append(words, strings.ToLower(string(word)))
			word = nil
		}
	}
	runes := []rune(name)
	for i, c := range runes {
		if !unicode.IsLetter(c) {
			flush()
			continue
		}
		if unicode.IsUpper(c) && i > 0 {
			afterLower := unicode.IsLower(runes[i-1])
			endsAcronym := unicode.IsUpper(runes[i-1]) && i+1 < len(runes) && unicode.IsLower(runes[i+1])
			if afterLower || endsAcronym {
				flush()
			}
		}
		word = append(word, c)
	}
	flush()
	return words
}

// noValue are the first words of flags that take no value, such as --no-password.
var noValue = []string{
	"no", "without", "skip", "disable", "enable", "ask", "prompt", "show", "generate", "require",
}

// commandWords are in the names of lists that hold command lines, such as args,
// extraArgs or kubeletFlags.
var commandWords = []string{
	"command", "commands", "cmd", "cmds", "cmdline", "args", "arg", "arguments", "argument", "argv", "extraargs",
	"entrypoint", "exec", "runcmd", "bootcmd", "flags", "flag", "options", "opts",
}

// holdsCommandLine reports whether a list with this name holds the parts of a
// command line. In other lists, such as the verbs of a role, an item that looks like
// a flag says nothing about the next one.
func holdsCommandLine(name string) bool {
	words := splitWords(name)
	for i, word := range words {
		if slices.Contains(commandWords, word) || word == "point" && i > 0 && words[i-1] == "entry" { // entryPoint
			return true
		}
	}
	return false
}

// isFlagValue reports whether the argument after a secret flag can be its value.
func isFlagValue(argument string) bool {
	return !strings.HasPrefix(argument, "-") && isValue(argument)
}

// isValue tells a value from punctuation such as "*", which is more likely what a
// rule is about. Only a password has a lot of different punctuation.
func isValue(s string) bool {
	const minPassword = 8
	return strings.ContainsFunc(s, func(c rune) bool { return unicode.IsLetter(c) || unicode.IsDigit(c) }) ||
		len(s) >= minPassword && strings.Trim(s, "*/,. -") != ""
}

var flagName = regexp.MustCompile(`^--?[A-Za-z0-9][A-Za-z0-9_.-]*$`)

// isSecretFlag reports whether the argument after this one is a secret.
func isSecretFlag(argument string) bool {
	if !flagName.MatchString(argument) { // such as the BEGIN line of a key
		return false
	}
	words := splitWords(argument)
	return classify(argument) != notSensitive && !slices.Contains(noValue, words[0]) && words[len(words)-1] != "stdin"
}

// isReferenceField reports whether the field of an object with a sensitive name
// says where the secret is instead of holding it. fields are the object's.
func isReferenceField(fields iter.Seq[string], key string) bool {
	if strings.EqualFold(key, "key") {
		for sibling := range fields {
			if slices.Contains(besideKey, strings.ToLower(sibling)) {
				return true
			}
		}
		return false
	}
	words := splitWords(key)
	return len(words) > 0 && slices.Contains(harmlessEndings, words[len(words)-1]) ||
		slices.Contains(referenceFields, strings.ToLower(key))
}

// namesSecret reports whether an object with these text fields is a name and value
// pair, such as an environment variable, whose name is sensitive. A label selector
// or a toleration also has a key and values, but its operator tells it apart.
func namesSecret(fields iter.Seq2[string, string]) bool {
	found := false
	for key, name := range fields {
		if key == "operator" {
			return false
		}
		found = found || slices.Contains(pairNames, strings.ToLower(key)) && classify(name) != notSensitive
	}
	return found
}

func isSecretKind(kind, apiVersion string) bool {
	return !strings.Contains(apiVersion, "/") &&
		(strings.EqualFold(kind, "Secret") || strings.EqualFold(kind, "SecretList"))
}

func isSecretData(field string) bool { return field == "data" || field == "stringData" }

func isPairValue(key string) bool { return slices.Contains(pairValues, strings.ToLower(key)) }

// Path selects a field whose value is always redacted.
type Path struct{ segments []string }

// ParsePath parses a path such as spec.forProvider.userData. Lists don't have to
// be mentioned: spec.containers.args covers every container. "*" stands for any
// key or list item, and a key with dots goes in brackets and double quotes:
// metadata.annotations["example.com/note"].
func ParsePath(path string) (Path, error) {
	invalid := fmt.Errorf("invalid redaction path %q", path)
	var segments []string
	for rest := path; rest != ""; {
		var segment string
		if quoted, ok := strings.CutPrefix(rest, `["`); ok {
			if segment, rest, ok = strings.Cut(quoted, `"]`); !ok {
				return Path{}, invalid
			}
		} else {
			end := strings.IndexAny(rest, ".[")
			if end < 0 {
				end = len(rest)
			}
			segment, rest = rest[:end], rest[end:]
		}
		if segment == "" {
			return Path{}, invalid
		}
		segments = append(segments, segment)
		if after, ok := strings.CutPrefix(rest, "."); ok {
			if after == "" || after[0] == '[' {
				return Path{}, invalid
			}
			rest = after
		} else if rest != "" && !strings.HasPrefix(rest, `["`) {
			return Path{}, invalid
		}
	}
	if len(segments) == 0 {
		return Path{}, invalid
	}
	return Path{segments: segments}, nil
}

// advance returns what is left of the paths below key, and whether one of them
// ends there. Only "*" matches the empty key, which stands for a list's items.
func advance(active [][]string, key string) (next [][]string, whole bool) {
	for _, path := range active {
		if path[0] != "*" && (key == "" || path[0] != key) {
			continue
		}
		if len(path) == 1 {
			whole = true
		} else {
			next = addPath(next, path[1:])
		}
	}
	return next, whole
}

// addPath adds a path that isn't there yet: in nested lists, "*" could otherwise
// lead to the same one in ever more ways.
func addPath(paths [][]string, path []string) [][]string {
	if slices.ContainsFunc(paths, func(p []string) bool { return slices.Equal(p, path) }) {
		return paths
	}
	return append(paths, path)
}
