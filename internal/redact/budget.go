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
	"context"
	"errors"
)

// ErrTooMuchWork is returned for a manifest that takes more work to redact than
// its size justifies, such as one with documents nested in strings over and over.
// The manifest is the cause, not a lack of time.
var ErrTooMuchWork = errors.New("the manifest takes too much work to redact")

const (
	// workPerByte is how much work a manifest may take for every byte that is
	// allowed. Work is counted in bytes read or written. Searching a text takes
	// about 10 per byte, and a document in a string is searched once more for every
	// level of nesting.
	workPerByte = 100

	// Costs of what isn't proportional to the text.
	parserCost = 1024 // the buffers of a YAML parser
	nodeCost   = 32   // a YAML node or a field

	checkEvery = 16 << 10 // work between two looks at the context
)

// budget counts all work on one manifest as it happens. Once it is used up or the
// context has ended, everything stops, and the result is thrown away.
type budget struct {
	ctx       context.Context
	left      int
	unchecked int
	err       error
}

func newBudget(ctx context.Context, work int) *budget {
	return &budget{ctx: ctx, left: work, err: ctx.Err()}
}

// spend reports whether there is budget for the work that is about to be done.
func (b *budget) spend(work int) bool {
	if b.err != nil {
		return false
	}
	if b.left -= work; b.left < 0 {
		b.err = ErrTooMuchWork
		return false
	}
	if b.unchecked += work; b.unchecked >= checkEvery {
		b.unchecked = 0
		b.err = b.ctx.Err()
	}
	return b.err == nil
}
