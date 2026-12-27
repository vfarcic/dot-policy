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

package judge

import "strings"

const quotePrefix = "> "

// lineBreaks are the characters other than \n that a model may read as the start
// of a new line.
var lineBreaks = strings.NewReplacer(
	"\r\n", "\n", "\r", `\r`, "\v", `\v`, "\f", `\f`, "\u0085", `\u0085`, "\u2028", `\u2028`, "\u2029", `\u2029`)

// Quote marks every line of untrusted text with "> ". A prompt built from it can
// say that quoted lines are data, and nothing in the text can pass for a line of
// the prompt, such as the heading of the rules or the end of the text.
func Quote(text string) string {
	return quotePrefix + strings.ReplaceAll(lineBreaks.Replace(text), "\n", "\n"+quotePrefix)
}

// OneLine joins the lines of a rule, so that each rule takes one line of a prompt.
func OneLine(text string) string {
	return strings.Join(strings.Fields(lineBreaks.Replace(text)), " ")
}
