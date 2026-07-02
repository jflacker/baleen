// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jackson Flacker

package policy

import (
	"context"
	"fmt"
	"time"
)

type yankedRule struct{}

func (yankedRule) evaluate(_ context.Context, fc FileContext) Decision {
	if !fc.File.Yanked.Value {
		return Allowed
	}
	reason := fc.File.Yanked.Reason
	if reason == "" {
		reason = "file is yanked upstream"
	}
	return deny("yanked", reason)
}

type minAgeRule struct {
	minAge time.Duration
	now    func() time.Time
}

func (r minAgeRule) evaluate(_ context.Context, fc FileContext) Decision {
	if fc.File.UploadTime.IsZero() {
		// Fail closed: quarantine is meaningless without an upload time.
		return deny("min_release_age", "upstream provided no upload-time metadata")
	}
	age := r.now().Sub(fc.File.UploadTime)
	if age < r.minAge {
		return deny("min_release_age", fmt.Sprintf("released %s ago, quarantine window is %s", age.Round(time.Minute), r.minAge))
	}
	return Allowed
}
