// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"testing"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	stashv1 "github.com/carabiner-dev/stash/api/carabiner/stash/v1"
)

// An annotation reads as its value, not as the encoding of what wraps it.
func TestAnnotationString(t *testing.T) {
	t.Parallel()
	wrap := func(m proto.Message) *anypb.Any {
		a, err := anypb.New(m)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	for name, tc := range map[string]struct {
		value *anypb.Any
		want  string
	}{
		"a string, as the server wraps it": {wrap(wrapperspb.String("4e4d18a6-517d")), "4e4d18a6-517d"},
		"a string value":                   {wrap(structpb.NewStringValue("main")), "main"},
		"a number":                         {wrap(structpb.NewNumberValue(3)), "3"},
		"a type nobody knows":              {&anypb.Any{TypeUrl: "type.example/unknown", Value: []byte("raw")}, "raw"},
	} {
		if got := annotationString(tc.value); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}

	att := protoToAttestation(&stashv1.Attestation{Subjects: []*stashv1.Subject{{
		Name: "image", Digest: map[string]string{"sha256": "aa"},
		Annotations: map[string]*anypb.Any{"target": wrap(wrapperspb.String("on-artifacts"))},
	}}})
	if len(att.Subjects) != 1 || att.Subjects[0].Annotations["target"] != "on-artifacts" {
		t.Errorf("the subject's annotations = %+v", att.Subjects)
	}
}
