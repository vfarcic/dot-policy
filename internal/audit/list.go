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

package audit

import (
	"context"
	"errors"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// Objects per request. Each can have more than a megabyte, except for metadata.
const (
	pageSize       = 50
	ownerPageSize  = 500
	reportPageSize = 10
)

// eachPage lists objects page by page into list and calls use after each page.
//
// Judging a page can take longer than the API server keeps the snapshot the pages
// come from. The error then carries a token to go on with the current state, which
// can't skip objects that existed all the time.
func eachPage(ctx context.Context, reader client.Reader, list client.ObjectList, size int64, use func() error,
	options ...client.ListOption) error {
	token, resumed := "", false
	for {
		err := reader.List(ctx, list, append([]client.ListOption{client.Limit(size), client.Continue(token)}, options...)...)
		if next := resumeToken(err); next != "" && !resumed {
			token, resumed = next, true
			continue
		}
		if err != nil {
			return err
		}
		resumed = false
		if err := use(); err != nil {
			return err
		}
		if token = list.GetContinue(); token == "" {
			return nil
		}
	}
}

func resumeToken(err error) string {
	var status apierrors.APIStatus
	if apierrors.IsResourceExpired(err) && errors.As(err, &status) {
		return status.Status().Continue
	}
	return ""
}
