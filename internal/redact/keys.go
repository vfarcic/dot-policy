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
	"encoding/asn1"
	"encoding/base64"
	"math/big"
	"regexp"
	"slices"
	"strings"
)

// Private keys are found by their content. After a BEGIN line, each run of base64
// is looked at on its own: it is hidden if it looks like a line of a key, whatever
// separates it from the one before, and stays visible otherwise. A header alone
// hides nothing, or it would be a way to hide anything from the judges.

const (
	privateKeyLabel = "PRIVATE KEY"

	// maxGap is how far a line of a key may be from the one before, or from the BEGIN
	// line, in bytes. PEM headers such as "DEK-Info: ..." have to fit.
	maxGap = 256

	// longRun is the length from which a run is recognized by itself. A shorter one
	// also has to be separated like a line of the key.
	longRun = 40

	// shortLine is the length below which random characters can pass for a name.
	shortLine = 20

	// minKeyMaterial is the shortest base64 text taken for a private key. The
	// smallest real ones have 64 characters.
	minKeyMaterial = 40
)

var (
	privateKeyBegin = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----`)
	privateKeyEnd   = regexp.MustCompile(`-----END [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----`)
)

// encodedBegin is "-----BEGIN " in base64, for each of its three alignments, without
// the characters that depend on what is around it.
var encodedBegin = func() (encoded [3]string) {
	for before := range encoded {
		text := base64.RawStdEncoding.EncodeToString([]byte(strings.Repeat(" ", before) + "-----BEGIN "))
		encoded[before] = text[(before+2)/3*4:][:12]
	}
	return encoded
}()

// privateKeys finds private keys in PEM format, and the same in base64.
func (f *finder) privateKeys(s string) []span {
	keys := f.keyLines(s)
	spans := make([]span, 0, len(keys))
	for _, lines := range keys {
		spans = append(spans, joinLines(s, lines)...)
	}
	return spans
}

// keyLines returns the lines of every private key.
func (f *finder) keyLines(s string) [][]span {
	return append(f.pemKeys(s, false), f.encodedKeys(s)...)
}

// mayHoldKey reports whether it is worth looking for private keys.
func mayHoldKey(s string) bool {
	return strings.Contains(s, privateKeyLabel) ||
		slices.ContainsFunc(encodedBegin[:], func(begin string) bool { return strings.Contains(s, begin) })
}

// pemKeys returns the lines of every key in PEM format. In text that was encoded,
// a header without a key isn't worth hiding.
func (f *finder) pemKeys(s string, encoded bool) [][]span {
	if !strings.Contains(s, privateKeyLabel) {
		return nil
	}
	var keys [][]span
	begins := f.matches(privateKeyBegin, s)
	for i, begin := range begins {
		end := len(s)
		if i+1 < len(begins) {
			end = begins[i+1][0]
		}
		// Every byte belongs to one header at most, so all of this is linear.
		key := pemKey{text: s, prefix: linePrefix(s[:begin[0]]), encoded: encoded}
		if !f.work.spend(end - begin[1]) {
			return nil
		}
		lines := key.find(begin[1], end)
		if lines == nil && encoded {
			continue
		}
		lines = append([]span{{begin[0], begin[1]}}, lines...)
		for _, line := range lines {
			f.found(s[line.start:line.end])
		}
		keys = append(keys, lines)
	}
	return keys
}

// joinLines joins the lines of a key that nothing but white space and quotes
// separates. Anything else stays visible: a "*" between two lines may be what a rule
// is about, and whoever wrote the manifest may have put the lines around it.
func joinLines(s string, lines []span) []span {
	if len(lines) == 0 {
		return nil
	}
	joined := lines[:1:1]
	for _, line := range lines[1:] {
		last := &joined[len(joined)-1]
		if isBlank(s[last.end:line.start]) {
			last.end = line.end
		} else {
			joined = append(joined, line)
		}
	}
	return joined
}

// pemKey collects the lines of one key.
type pemKey struct {
	text    string
	prefix  string // what the BEGIN line starts with, if it could be base64
	encoded bool

	lines       []span
	body        strings.Builder
	width       int
	first, last string // separators
	complete    bool   // the last line was found
	checked     bool   // and so was its checksum
}

// find returns the lines between from and to, and the END line, or nil if there is
// no key.
func (k *pemKey) find(from, to int) []span {
	region := k.text[from:to]
	if next := strings.Index(region, "-----BEGIN "); next >= 0 {
		region = region[:next]
	}
	footer := privateKeyEnd.FindStringIndex(region)
	if footer != nil {
		region = region[:footer[0]]
	}
	limit := from + len(region)
	last := from // the end of the last line
	for at := from; ; {
		r, ok := nextRun(k.text[:limit], at, k.prefix)
		if !ok || r.start-last > maxGap {
			break
		}
		at = r.end
		if k.add(r, k.text[last:r.start], limit) {
			last = r.end
		}
	}
	short := k.encoded && limit == len(k.text) && len(region) < minKeyMaterial // cut off
	if k.body.Len() < minKeyMaterial && (!short || len(k.lines) == 0) {
		return nil
	}
	if footer != nil && from+footer[0]-last <= maxGap {
		end := from + footer[1]
		if k.encoded && strings.TrimSpace(k.text[end:]) == "" {
			end = len(k.text)
		}
		k.lines = append(k.lines, span{from + footer[0], end})
	}
	return k.lines
}

// add adds the run if it is the key's next line. All lines have the same length,
// except the last one, which can be shorter.
func (k *pemKey) add(r run, separator string, limit int) bool {
	if k.complete {
		// The checksum of a PGP key follows its last line.
		if k.checked || len(r.text) != 4 || separator != k.last+"=" {
			return false
		}
		k.checked = true
		k.lines = append(k.lines, r.span)
		return true
	}
	atEnd := k.encoded && r.end == len(k.text) // of what is left of a cut-off key
	cutOff := len(k.lines) == 0 && atEnd && len(r.text) < minKeyMaterial && isPunctuation(separator)
	if !cutOff && (separator != "" && !isAlone(k.text, r, limit) || !k.isLine(r.text, separator, atEnd)) {
		return false
	}
	if len(r.text) > k.width && k.width > 0 { // what came before was something else
		k.width, k.lines = 0, nil
		k.body.Reset()
	}
	if k.width == 0 {
		k.first, k.width = separator, len(r.text)
	}
	k.last = separator
	k.complete = len(r.text) < k.width || strings.HasSuffix(r.text, "=")
	k.body.WriteString(r.text)
	k.lines = append(k.lines, r.span)
	return true
}

// isLine reports whether the text looks like the key's next line.
func (k *pemKey) isLine(text, separator string, atEnd bool) bool {
	switch size := len(text); {
	case size >= longRun && (k.width < longRun || k.width == size):
		return k.looksLikeKey(text)
	case k.width == 0 || k.width == size:
		return (isPunctuation(separator) || k.repeats(separator)) && looksRandom(text) && !looksLikeWords(text)
	case size < k.width:
		// Something else could follow a key, so the last line has to follow in the same
		// way as the others.
		return k.repeats(separator) && (atEnd || k.isLastLine(text))
	}
	return false
}

func (k *pemKey) repeats(separator string) bool {
	return separator == k.last || separator == k.first
}

// isAlone reports whether the run isn't part of something else, such as "eu" in
// "eu-west-1".
func isAlone(text string, r run, limit int) bool {
	const joins = "-_.@%~$"
	if r.start > 0 && strings.IndexByte(joins, text[r.start-1]) >= 0 {
		return false
	}
	if r.end >= limit {
		return true
	}
	next := text[r.end]
	if strings.HasSuffix(r.text, "=") && (isBase64(next) || next == '=') { // name=value
		return false
	}
	return strings.IndexByte(joins, next) < 0 && next < 0x80
}

// looksLikeKey tells a long line of a key from a path, a name and base64 of text.
func (k *pemKey) looksLikeKey(line string) bool {
	if !hasBothCases(line) || changes(line, false) < len(line)/4 || strings.Count(line, "/") > len(line)/8 {
		return false
	}
	// Lines don't have to start where four characters stand for three bytes.
	start := 0
	if k.width == len(line) {
		start = (4 - k.body.Len()%4) % 4
	}
	aligned := strings.TrimRight(line[start:], "=")
	decoded, _ := base64.RawStdEncoding.DecodeString(aligned[:len(aligned)/4*4])
	printable := 0
	for _, c := range decoded {
		if c >= ' ' && c <= '~' || c == '\n' || c == '\r' || c == '\t' {
			printable++
		}
	}
	return printable < len(decoded)*9/10
}

// isLastLine reports whether a line that is shorter than the others belongs to the
// key.
func (k *pemKey) isLastLine(line string) bool {
	if (k.body.Len()+len(line))%4 != 0 && len(line) < shortLine {
		return false
	}
	return !looksLikeWords(line) || isRSAKey(k.body.String()+line)
}

// looksLikeWords tells names such as publicRead, UsEast1 and t3xlarge from random
// characters. A short random line looks like that too, now and then.
func looksLikeWords(s string) bool {
	s = strings.TrimRight(s, "=")
	perWord := 4
	if len(s) >= shortLine {
		perWord = 6 // still far from random, where it is about 2
	}
	return !hasBothCases(s) || changes(s, true) <= max(2, len(s)/perWord)
}

// changes counts how often the kind of character changes. camel says that a lowercase
// letter after an uppercase one is no change.
func changes(s string, camel bool) int {
	kind := func(c byte) int {
		switch {
		case c >= 'a' && c <= 'z':
			return 0
		case c >= 'A' && c <= 'Z':
			return 1
		case c >= '0' && c <= '9':
			return 2
		}
		return 3
	}
	count := 0
	for i := 1; i < len(s); i++ {
		before, now := kind(s[i-1]), kind(s[i])
		if before != now && (!camel || before != 1 || now != 0) {
			count++
		}
	}
	return count
}

// isRSAKey reports whether base64 text is a whole RSA key. Its last part depends on
// the others, so nothing else can pass for it.
func isRSAKey(body string) bool {
	const maxBody = 16 << 10
	if len(body) > maxBody {
		return false
	}
	der, err := base64.StdEncoding.DecodeString(body)
	if err != nil {
		return false
	}
	var pkcs8 struct {
		Version    int
		Algorithm  asn1.RawValue
		PrivateKey []byte
	}
	if _, err := asn1.Unmarshal(der, &pkcs8); err == nil {
		der = pkcs8.PrivateKey
	}
	var key struct {
		Version                     int
		N, E, D, P, Q, DP, DQ, QInv *big.Int
	}
	if rest, err := asn1.Unmarshal(der, &key); err != nil || len(rest) > 0 || key.P.Sign() <= 0 {
		return false
	}
	product := new(big.Int).Mul(key.P, key.Q)
	inverse := new(big.Int).Mul(key.QInv, key.Q)
	return product.Cmp(key.N) == 0 && inverse.Mod(inverse, key.P).Cmp(big.NewInt(1)) == 0
}

// run is a stretch of base64.
type run struct {
	span
	text string // without the backslashes of "\/"
}

func isBase64(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '+' || c == '/'
}

// nextRun returns the first run from at on. Escapes such as \n and \\n aren't part
// of a run, and neither is prefix at the start of a line.
func nextRun(s string, at int, prefix string) (run, bool) {
	newLine := at == 0
	for at < len(s) {
		c := s[at]
		if c == '\\' {
			slash, size := escape(s[at:])
			if slash {
				break
			}
			at += size
			newLine = true
			continue
		}
		if isBase64(c) {
			if rest, ok := strings.CutPrefix(s[at:], prefix); prefix != "" && newLine && ok {
				at = len(s) - len(rest)
				newLine = false
				continue
			}
			break
		}
		newLine = c == '\n' || c == '\r' || newLine && (c == ' ' || c == '\t')
		at++
	}
	if at >= len(s) {
		return run{}, false
	}
	start, escaped := at, false
	for at < len(s) {
		if isBase64(s[at]) {
			at++
			continue
		}
		if s[at] != '\\' {
			break
		}
		slash, size := escape(s[at:])
		if !slash {
			break
		}
		escaped = true
		at += size
	}
	for range 2 {
		if at < len(s) && s[at] == '=' {
			at++
		}
	}
	text := s[start:at]
	if escaped {
		text = strings.ReplaceAll(text, `\`, "")
	}
	return run{span{start, at}, text}, true
}

// escape returns the length of the escape at the start of s, whose backslashes may
// be escaped themselves, and whether it stands for a slash.
func escape(s string) (slash bool, size int) {
	for size < len(s) && s[size] == '\\' {
		size++
	}
	rest := s[size:]
	switch {
	case rest == "":
		return false, size
	case rest[0] == '/':
		return true, size + 1
	case strings.IndexByte("nrt", rest[0]) >= 0:
		return false, size + 1
	case len(rest) >= 5 && strings.EqualFold(rest[:4], "u000"):
		return false, size + 5
	}
	return false, size
}

// linePrefix returns the + or // at the start of the line that before ends with.
func linePrefix(before string) string {
	before = before[max(0, len(before)-maxGap):]
	line := strings.TrimLeft(before[strings.LastIndexAny(before, "\n\r")+1:], " \t")
	if len(line) <= 3 && strings.Trim(line, "+/") == "" {
		return line
	}
	return ""
}

// isPunctuation reports whether a separator holds only what can stand between the
// lines of a key in a file or a script.
func isPunctuation(separator string) bool {
	return consistsOf(separator, " \t\r\n\"'`+#/>|,;*-[]()", true)
}

// isBlank reports whether a separator holds only white space, also escaped, and
// quotes.
func isBlank(separator string) bool {
	return consistsOf(separator, " \t\r\n\"'`", false)
}

// consistsOf reports whether s holds nothing but escapes and the characters. slashes
// says whether that includes escaped slashes.
func consistsOf(s, characters string, slashes bool) bool {
	for i := 0; i < len(s); {
		if s[i] == '\\' {
			slash, size := escape(s[i:])
			if slash && !slashes {
				return false
			}
			i += size
			continue
		}
		if strings.IndexByte(characters, s[i]) < 0 {
			return false
		}
		i++
	}
	return true
}

// encodedKeys returns the lines of every key in base64 text, on one line or wrapped,
// wherever the key starts in it.
func (f *finder) encodedKeys(s string) [][]span {
	if len(s) < minKeyMaterial || !f.work.spend(len(s)) {
		return nil
	}
	var keys [][]span
	var block []run
	flush := func() {
		keys = append(keys, f.keysInBlock(block)...)
		block = nil
	}
	last := "" // separator
	for at := 0; ; {
		r, ok := nextRun(s, at, "")
		if !ok {
			break
		}
		at = r.end
		if len(block) > 0 {
			before := block[len(block)-1]
			separator := s[before.end:r.start]
			var follows bool
			switch width := len(block[0].text); {
			case strings.HasSuffix(before.text, "=") || len(before.text) != width || len(separator) > maxGap:
			case len(r.text) == width:
				follows = isPunctuation(separator) || separator == last || width >= longRun
			case len(r.text) < width: // the last line, or something else
				follows = len(block) > 1 && separator == last && isAlone(s, r, len(s)) &&
					(len(r.text) >= shortLine || !looksLikeWords(r.text))
			}
			if follows {
				last = separator
				block = append(block, r)
				continue
			}
			flush()
		}
		if len(r.text) >= len(encodedBegin[0]) {
			block = append(block, r)
		}
	}
	if len(block) > 0 {
		flush()
	}
	return keys
}

// keysInBlock decodes the lines of one base64 text together and returns the lines
// that hold keys.
func (f *finder) keysInBlock(block []run) [][]span {
	var body string
	if len(block) == 1 {
		body = block[0].text
	} else {
		var joined strings.Builder
		for _, r := range block {
			joined.WriteString(r.text)
		}
		body = joined.String()
	}
	if len(body) < minKeyMaterial || !f.work.spend(len(body)) {
		return nil
	}
	// Something else may precede the base64 text without a separator, so it can start
	// at any of four positions.
	var tried [4]bool
	var keys [][]span
	for _, begin := range encodedBegin {
		for at := 0; ; {
			next := strings.Index(body[at:], begin)
			if next < 0 {
				break
			}
			at += next + 1
			start := (at - 1) % 4
			if tried[start] {
				continue
			}
			tried[start] = true
			text := strings.TrimRight(body[start:], "=")
			if !f.work.spend(len(text)) {
				return nil
			}
			// What was decoded before an error counts too.
			bytes, _ := base64.RawStdEncoding.DecodeString(text[:len(text)-boolInt(len(text)%4 == 1)])
			decoded := string(bytes)
			var parts []span
			for _, lines := range f.pemKeys(decoded, true) {
				parts = append(parts, joinLines(decoded, lines)...)
			}
			for _, key := range merge(parts) {
				if !f.work.spend(len(block)) {
					return nil
				}
				end := start + (key.end*4+2)/3
				if key.end == len(decoded) {
					end = len(body)
				}
				keys = append(keys, inBlock(block, span{start + key.start*4/3, end}))
			}
		}
	}
	return keys
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// inBlock returns where a part of the block's text is, line by line.
func inBlock(block []run, part span) []span {
	var spans []span
	offset := 0
	for _, r := range block {
		start, end := max(part.start-offset, 0), min(part.end-offset, len(r.text))
		offset += len(r.text)
		if start >= end {
			continue
		}
		if len(r.text) != r.end-r.start { // it has escapes, so positions differ
			spans = append(spans, r.span)
			continue
		}
		spans = append(spans, span{r.start + start, r.start + end})
	}
	return spans
}
