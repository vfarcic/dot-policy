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
	"encoding/json"
	"iter"
	"regexp"
	"slices"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	yamlv3 "go.yaml.in/yaml/v3"
)

// state says why the part of a document below a field is secret. The states are
// flags, so a node that several aliases stand for is visited a few times at most.
type state uint8

const (
	// sensitive: below a field with a sensitive name.
	sensitive state = 1 << iota
	// everything: all keys and values.
	everything
	// leaves: all values, but not the keys. For the data of a Secret.
	leaves
	// pair: the value of this mapping belongs to a sensitive name.
	pair
	// secretItems: the list holds Secrets, which don't have to name their kind.
	secretItems
	// secretItem: a Secret that doesn't have to name its kind.
	secretItem
	// commandLine: the list holds the parts of a command line.
	commandLine
)

// document is a YAML or JSON document inside a string. It is parsed only to know
// what each scalar means. The scalars are then found in the text itself, and
// aliases aren't expanded: what they stand for is redacted where it is defined.
type document struct {
	*finder
	text  string
	depth int
	spans []span
	seen  map[visit]bool // nodes with an anchor
}

type visit struct {
	node *yamlv3.Node
	state
}

// documentEnd is a line that ends a YAML document. What follows it on its line is a
// comment or, after "---", a document.
var documentEnd = regexp.MustCompile(`\n(?:---|\.\.\.(?:[ \t\r\n]|$))`)

// documents finds the secrets in the YAML or JSON documents in s. commandLine says that
// the field that holds s has the name of a command line.
func (f *finder) documents(s string, depth int, commandLine bool) []span {
	ends := append(f.matches(documentEnd, s), []int{len(s), len(s)})
	spans := make([]span, 0, len(ends))
	start := 0
	for _, end := range ends {
		spans = append(spans, f.part(s, start, end[0], depth, commandLine)...)
		start = min(end[0]+len("\n---"), len(s)) // not after a line break that ends the match
	}
	return spans
}

// part finds the secrets in a part of s that holds one YAML document, or JSON values
// one after another. The YAML parser would only read the first of those.
func (f *finder) part(s string, start, end, depth int, commandLine bool) []span {
	var spans []span
	skipped := preamble(s[start:end])
	if text := s[start+skipped : end]; strings.HasPrefix(text, "{") || strings.HasPrefix(text, "[") {
		if !f.work.spend(2 * len(text)) {
			return nil
		}
		values := json.NewDecoder(strings.NewReader(text))
		at := 0
		for {
			var value json.RawMessage
			if values.Decode(&value) != nil || value[0] != '{' && value[0] != '[' {
				break
			}
			next := int(values.InputOffset())
			spans = append(spans, shift(f.document(text[at:next], depth, commandLine), start+skipped+at)...)
			at = next
		}
		if at > 0 {
			start += skipped + at // what isn't JSON may be YAML
		}
	}
	return append(spans, shift(f.document(s[start:end], depth, commandLine), start)...)
}

// preamble returns the length of what can stand before a document: white space,
// comments and "---".
func preamble(text string) int {
	rest := text
	for {
		rest = strings.TrimLeft(rest, " \t\r\n\ufeff")
		if after, ok := strings.CutPrefix(rest, "---"); ok && strings.TrimLeft(after, " \t\r\n") != after {
			rest = after
			continue
		}
		if !strings.HasPrefix(rest, "#") {
			return len(text) - len(rest)
		}
		size := strings.IndexAny(rest, "\r\n")
		if size < 0 {
			return len(text)
		}
		rest = rest[size:]
	}
}

// surrogate is half of a character in JSON, such as an emoji. YAML doesn't have it.
var surrogate = regexp.MustCompile(`\\u[dD][89a-fA-F][0-9a-fA-F]{2}`)

// replaceSurrogates replaces them with characters for private use, U+E000 to U+E7FF,
// which a YAML parser accepts. All positions in the text stay the same.
func replaceSurrogates(text string) string {
	return surrogate.ReplaceAllStringFunc(text, func(escape string) string {
		third := strings.IndexByte("89abcdef", escape[3]|0x20)
		return `\ue` + string("01234567"[third]) + escape[4:]
	})
}

var replacedPair = regexp.MustCompile(`[\x{E000}-\x{E3FF}][\x{E400}-\x{E7FF}]`)

// restoreSurrogates returns the characters that were meant.
func restoreSurrogates(s string) string {
	return replacedPair.ReplaceAllStringFunc(s, func(pair string) string {
		const moved = 0xE000 - 0xD800
		halves := []rune(pair)
		return string(utf16.DecodeRune(halves[0]-moved, halves[1]-moved))
	})
}

func (f *finder) document(text string, depth int, inCommandLine bool) []span {
	const byteOrderMark = "\ufeff"
	if rest, ok := strings.CutPrefix(text, byteOrderMark); ok {
		return shift(f.document(rest, depth, inCommandLine), len(byteOrderMark))
	}
	if !strings.ContainsAny(text, ":-?[{") { // nothing but a scalar
		return nil
	}
	if !f.work.spend(parserCost + 2*len(text)) {
		return nil
	}
	if surrogate.MatchString(text) {
		text = replaceSurrogates(text)
		found := f.found
		f = &finder{work: f.work, found: func(secret string) { found(restoreSurrogates(secret)) }}
	}
	var root yamlv3.Node
	if yamlv3.Unmarshal([]byte(text), &root) != nil || len(root.Content) != 1 {
		return nil
	}
	d := &document{finder: f, text: text, depth: depth, seen: map[visit]bool{}}
	if top := root.Content[0]; top.Kind == yamlv3.ScalarNode || !d.locate(top) {
		return nil
	}
	var s state
	if inCommandLine {
		s = commandLine
	}
	d.visit(root.Content[0], s)
	return d.spans
}

// locate replaces the column of every scalar with its offset in the text. The
// parser counts lines and characters.
func (d *document) locate(root *yamlv3.Node) bool {
	lines := lineStarts(d.text)
	line, column, offset := 0, 0, 0
	var walk func(*yamlv3.Node) bool
	walk = func(node *yamlv3.Node) bool {
		if !d.work.spend(nodeCost) {
			return false
		}
		if node.Kind == yamlv3.ScalarNode {
			if node.Line-1 >= len(lines) {
				node.Column = len(d.text)
				return true
			}
			// Scalars come in the order of the text, so no line is read twice.
			if node.Line-1 != line || node.Column-1 < column {
				line, column, offset = node.Line-1, 0, lines[node.Line-1]
			}
			from := offset
			for ; column < node.Column-1 && offset < len(d.text); column++ {
				_, size := utf8.DecodeRuneInString(d.text[offset:])
				offset += size
			}
			node.Column = offset
			return d.work.spend(offset - from)
		}
		for _, child := range node.Content {
			if !walk(child) {
				return false
			}
		}
		return true
	}
	return walk(root)
}

// lineStarts returns the offsets of the lines, as the YAML parser counts them.
func lineStarts(s string) []int {
	starts := []int{0}
	for i := 0; i < len(s); {
		size := lineBreak(s[i:])
		if size == 0 {
			i++
			continue
		}
		i += size
		starts = append(starts, i)
	}
	return starts
}

// lineBreak returns the length of the line break at the start of s, or 0.
func lineBreak(s string) int {
	switch {
	case s == "":
		return 0
	case strings.HasPrefix(s, "\r\n"):
		return 2
	case s[0] == '\n' || s[0] == '\r':
		return 1
	}
	for _, unicodeBreak := range []string{"\u0085", "\u2028", "\u2029"} {
		if s[0] == unicodeBreak[0] && strings.HasPrefix(s, unicodeBreak) {
			return len(unicodeBreak)
		}
	}
	return 0
}

func (d *document) visit(node *yamlv3.Node, s state) {
	if node.Kind == yamlv3.AliasNode {
		node = node.Alias
	}
	if node.Anchor != "" { // also ends the loop of a document that contains itself
		if d.seen[visit{node, s}] {
			return
		}
		d.seen[visit{node, s}] = true
	}
	if !d.work.spend(nodeCost) {
		return
	}
	switch node.Kind {
	case yamlv3.ScalarNode:
		d.scalar(node, s)
	case yamlv3.SequenceNode:
		d.sequence(node, s)
	case yamlv3.MappingNode:
		d.mapping(node, s)
	}
}

func (d *document) sequence(node *yamlv3.Node, s state) {
	child := s & (sensitive | everything)
	if s&leaves != 0 {
		child |= everything
	}
	if s&secretItems != 0 {
		child |= secretItem
	}
	if s&pair != 0 {
		child |= pair // a list of mappings to merge
	}
	if s&commandLine != 0 {
		child |= commandLine // for a list in this one
	}
	afterFlag := false
	for _, item := range node.Content {
		text, isText := scalarText(item)
		if afterFlag && isText && isFlagValue(text) {
			d.visit(item, everything)
		} else {
			d.visit(item, child)
		}
		afterFlag = s&commandLine != 0 && isText && isSecretFlag(text)
	}
}

func (d *document) mapping(node *yamlv3.Node, s state) {
	isSecret := s&secretItem != 0 || isSecretKind(d.field(node, "kind"), d.field(node, "apiVersion"))
	secretPair := s&pair != 0 || namesSecret(d.fields(node))
	for i := 0; i+1 < len(node.Content); i += 2 {
		key, value := node.Content[i], node.Content[i+1]
		name, isText := scalarText(key)
		if !isText || s&everything != 0 {
			d.visit(key, s&everything)
		}
		child := s & (sensitive | everything | leaves)
		switch strength := classify(name); {
		case s&(everything|leaves) != 0:
		case name == mergeKey:
			if secretPair {
				child |= pair
			}
			if isSecret {
				child |= secretItem | secretItems
			}
		case name == LastAppliedAnnotation, secretPair && isPairValue(name), strength == strong && isNumber(value):
			child = everything
		case isSecret && isSecretData(name):
			child = leaves
		case strength != notSensitive:
			child |= sensitive
		case s&sensitive != 0 && isReferenceField(d.names(node), name):
			child = 0
		}
		if isSecret && name == itemsField {
			child |= secretItems
		}
		if holdsCommandLine(name) {
			child |= commandLine
		}
		d.visit(value, child)
	}
}

const mergeKey = "<<"

// fields yields the mapping's fields that hold text, also the merged ones.
func (d *document) fields(node *yamlv3.Node) iter.Seq2[string, string] {
	return func(yield func(string, string) bool) {
		d.eachField(node, true, func(key, value *yamlv3.Node) bool {
			name, _ := scalarText(key)
			text, ok := scalarText(value)
			return !ok || yield(name, text)
		})
	}
}

func (d *document) names(node *yamlv3.Node) iter.Seq[string] {
	return func(yield func(string) bool) {
		d.eachField(node, true, func(key, _ *yamlv3.Node) bool {
			name, _ := scalarText(key)
			return yield(name)
		})
	}
}

func (d *document) field(node *yamlv3.Node, wanted string) string {
	for name, text := range d.fields(node) {
		if name == wanted {
			return text
		}
	}
	return ""
}

func (d *document) eachField(node *yamlv3.Node, merged bool, yield func(key, value *yamlv3.Node) bool) bool {
	for i := 0; i+1 < len(node.Content); i += 2 {
		if !d.work.spend(1) {
			return false
		}
		key, value := node.Content[i], node.Content[i+1]
		if !merged || key.Value != mergeKey {
			if !yield(key, value) {
				return false
			}
			continue
		}
		sources := []*yamlv3.Node{value}
		if value.Kind == yamlv3.SequenceNode {
			sources = value.Content
		}
		for _, source := range sources {
			if source.Kind == yamlv3.AliasNode {
				source = source.Alias
			}
			if source.Kind == yamlv3.MappingNode && !d.eachField(source, false, yield) {
				return false
			}
		}
	}
	return true
}

func (d *document) scalar(node *yamlv3.Node, s state) {
	if node.Value == "" || node.Value == Marker {
		return
	}
	hidden := s&(everything|leaves) != 0 && node.ShortTag() != "!!null"
	if !hidden && s&sensitive != 0 {
		_, hidden = scalarText(node)
	}
	// Everything but quotes and escapes was already searched as a part of d.text.
	const quoted = yamlv3.DoubleQuotedStyle | yamlv3.SingleQuotedStyle
	escaped := node.Style&quoted != 0 && !strings.HasPrefix(d.text[min(node.Column+1, len(d.text)):], node.Value)
	if !hidden && !escaped && (d.depth+1 >= maxEmbedded || !mayHoldDocument(node.Value)) {
		return
	}
	if !d.work.spend(2 * len(node.Value)) {
		return
	}
	source := align(d.text, node)
	if source == nil {
		// Not expected. Hiding too little is worse than refusing the manifest.
		d.work.err = ErrTooMuchWork
		return
	}
	if hidden {
		value := strings.TrimSpace(node.Value)
		if value == "" {
			return
		}
		d.found(value)
		start := strings.Index(node.Value, value)
		d.spans = append(d.spans, span{source[start].start, source[start+len(value)-1].end})
		return
	}
	for _, inner := range d.finder.text(node.Value, d.depth+1, !escaped, s&commandLine != 0) {
		if inner.start < inner.end {
			d.spans = append(d.spans, span{source[inner.start].start, source[inner.end-1].end})
		}
	}
}

// scalarText returns the value of a node that is text, not a number for example.
func scalarText(node *yamlv3.Node) (string, bool) {
	if node.Kind == yamlv3.AliasNode {
		node = node.Alias
	}
	if node.Kind != yamlv3.ScalarNode {
		return "", false
	}
	const quoted = yamlv3.DoubleQuotedStyle | yamlv3.SingleQuotedStyle | yamlv3.LiteralStyle | yamlv3.FoldedStyle
	if node.Style&quoted != 0 {
		return node.Value, true
	}
	switch strings.ToLower(node.Value) {
	case "y", "n", "yes", "no", "on", "off": // Kubernetes reads them as true and false
		return "", false
	}
	switch node.ShortTag() {
	case "!!int", "!!float", "!!bool", "!!null":
		return "", false
	}
	return node.Value, true
}

func isNumber(node *yamlv3.Node) bool {
	if node.Kind == yamlv3.AliasNode {
		node = node.Alias
	}
	return node.Kind == yamlv3.ScalarNode && slices.Contains([]string{"!!int", "!!float"}, node.ShortTag())
}

// align returns for every byte of a scalar's value which part of the text it comes
// from, or nil if they don't match. Everything but white space has to be the same,
// after escapes are replaced: YAML only folds and indents lines.
func align(text string, node *yamlv3.Node) []span {
	at := skipProperties(text, node)
	doubleQuoted := node.Style&yamlv3.DoubleQuotedStyle != 0
	singleQuoted := node.Style&yamlv3.SingleQuotedStyle != 0
	switch {
	case doubleQuoted, singleQuoted:
		at++
	case node.Style&(yamlv3.LiteralStyle|yamlv3.FoldedStyle) != 0:
		for at < len(text) && lineBreak(text[at:]) == 0 {
			at++
		}
	}
	// next returns the character at a position and its length in the text. A line
	// break after a backslash is no character.
	next := func(at int) (char string, size int) {
		if doubleQuoted && text[at] == '\\' {
			return unescape(text[at:])
		}
		if singleQuoted && strings.HasPrefix(text[at:], "''") {
			return "'", 2
		}
		_, size = utf8.DecodeRuneInString(text[at:])
		return text[at : at+size], size
	}

	source := make([]span, 0, len(node.Value))
	for value := node.Value; value != ""; {
		_, length := utf8.DecodeRuneInString(value)
		wanted, from := value[:length], at
		if isSpace(wanted) {
			for at < len(text) {
				char, size := next(at)
				if char == "" && size > 0 {
					at += size
					continue
				}
				if char == wanted || isSpace(char) && lineBreak(char) > 0 && lineBreak(wanted) > 0 {
					from = at
					at += size
				}
				break
			}
		} else {
			for {
				if at >= len(text) {
					return nil
				}
				char, size := next(at)
				if size == 0 || char != wanted && char != "" && !isSpace(char) {
					return nil
				}
				from = at
				at += size
				if char == wanted {
					break
				}
			}
		}
		for range length {
			source = append(source, span{from, at})
		}
		value = value[length:]
	}
	return source
}

func isSpace(char string) bool { return char == " " || char == "\t" || lineBreak(char) > 0 }

// skipProperties returns where the scalar itself starts, after its anchor and tag.
func skipProperties(text string, node *yamlv3.Node) int {
	at := node.Column
	for at < len(text) {
		switch c := text[at]; {
		case c == '&':
			at += 1 + len(node.Anchor)
		case c == '!':
			for at < len(text) && !isSpace(text[at:at+1]) {
				at++
			}
		case c == '#' && at > node.Column:
			for at < len(text) && lineBreak(text[at:]) == 0 {
				at++
			}
		case isSpace(text[at : at+1]):
			at++
		default:
			return at
		}
	}
	return at
}

var escapes = map[byte]string{
	'0': "\x00", 'a': "\a", 'b': "\b", 't': "\t", '\t': "\t", 'n': "\n", 'v': "\v", 'f': "\f", 'r': "\r", 'e': "\x1b",
	' ': " ", '"': `"`, '\'': "'", '/': "/", '\\': `\`, 'N': "\u0085", '_': "\u00a0", 'L': "\u2028", 'P': "\u2029",
}

// unescape returns what the escape at the start of s stands for, and its length: 0
// if it isn't valid.
func unescape(s string) (char string, size int) {
	if len(s) < 2 {
		return "", 0
	}
	if size := lineBreak(s[1:]); size > 0 {
		return "", 1 + size
	}
	if char, ok := escapes[s[1]]; ok {
		return char, 2
	}
	digits := map[byte]int{'x': 2, 'u': 4, 'U': 8}[s[1]]
	if digits == 0 || len(s) < 2+digits {
		return "", 0
	}
	var code rune
	for _, c := range []byte(s[2 : 2+digits]) {
		digit := strings.IndexByte("0123456789abcdef", c|0x20)
		if digit < 0 {
			return "", 0
		}
		code = code<<4 | rune(digit)
	}
	return string(code), 2 + digits
}
