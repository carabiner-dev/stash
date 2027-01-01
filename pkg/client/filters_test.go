// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"testing"
	"time"
)

// The stored-date bounds travel as RFC 3339 UTC timestamps, and only when set.
func TestFiltersCreatedBoundsToQueryParams(t *testing.T) {
	since := time.Date(2026, 9, 1, 0, 0, 0, 0, time.FixedZone("CEST", 2*3600))
	until := time.Date(2026, 9, 30, 23, 59, 59, 999000000, time.UTC)

	params := (&Filters{CreatedSince: since, CreatedUntil: until}).toQueryParams(nil)
	if got := params.Get("created_since"); got != "2026-08-31T22:00:00Z" {
		t.Errorf("created_since = %q, want the instant in UTC", got)
	}
	if got := params.Get("created_until"); got != "2026-09-30T23:59:59.999Z" {
		t.Errorf("created_until = %q", got)
	}

	unset := (&Filters{PredicateType: "p"}).toQueryParams(nil)
	if unset.Has("created_since") || unset.Has("created_until") {
		t.Errorf("unset bounds must not be sent: %v", unset)
	}
}

// Each annotation of a subject travels under its own key, as digests do.
func TestFiltersSubjectAnnotationsToQueryParams(t *testing.T) {
	params := (&Filters{SubjectAnnotations: map[string]string{
		"dev.carabiner.complianceTarget": "t-1",
		"other":                          "",
	}}).toQueryParams(nil)
	if got := params.Get("subject.annotation.dev.carabiner.complianceTarget"); got != "t-1" {
		t.Errorf("annotation = %q", got)
	}
	if !params.Has("subject.annotation.other") {
		t.Errorf("an annotation with an empty value must be sent: %v", params)
	}
	if unset := (&Filters{PredicateType: "p"}).toQueryParams(nil); len(unset) != 1 {
		t.Errorf("no annotations must send none: %v", unset)
	}
}

// The exact matching of a digest's algorithm is sent only when asked for:
// left out, the server matches a git object's id and the plain hash it is.
func TestFiltersExactDigestAlgorithmToQueryParams(t *testing.T) {
	digest := map[string]string{"sha1": "c796d7fd674422b8320139a119160215596a0f6a"}

	params := (&Filters{SubjectDigest: digest, ExactDigestAlgorithm: true}).toQueryParams(nil)
	if got := params.Get("exact_digest_algorithm"); got != "true" {
		t.Errorf("exact_digest_algorithm = %q, want true", got)
	}
	if got := params.Get("subject.digest.sha1"); got != digest["sha1"] {
		t.Errorf("subject.digest.sha1 = %q", got)
	}

	if unset := (&Filters{SubjectDigest: digest}).toQueryParams(nil); unset.Has("exact_digest_algorithm") {
		t.Errorf("unset, it must not be sent: %v", unset)
	}
}
