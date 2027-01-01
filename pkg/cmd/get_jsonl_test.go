// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/carabiner-dev/stash/pkg/client"
)

// fakeReader is a store of attestations listed two to a page.
type fakeReader struct {
	ids   []string
	raw   map[string]string
	pages []int // the limit each listing asked for
	gets  []string
}

func (f *fakeReader) ListAttestations(_ context.Context, _, _ string, _ *client.Filters, cursor *client.Cursor) (*client.AttestationList, error) {
	f.pages = append(f.pages, cursor.Limit)
	start := 0
	if cursor.Token != "" {
		n, err := strconv.Atoi(cursor.Token)
		if err != nil {
			return nil, err
		}
		start = n
	}
	end := min(start+min(2, cursor.Limit), len(f.ids))
	list := &client.AttestationList{}
	for _, id := range f.ids[start:end] {
		list.Attestations = append(list.Attestations, &client.Attestation{ID: id})
	}
	if end < len(f.ids) {
		list.NextCursor = strconv.Itoa(end)
	}
	return list, nil
}

func (f *fakeReader) GetAttestationRaw(_ context.Context, _, _, id string) ([]byte, error) {
	f.gets = append(f.gets, id)
	raw, ok := f.raw[id]
	if !ok {
		return nil, errors.New("not found")
	}
	return []byte(raw), nil
}

func (f *fakeReader) GetAttestationPredicate(_ context.Context, _, _, id string) ([]byte, error) {
	return []byte(`{"predicate of": "` + id + `"}`), nil
}

func newFakeReader() *fakeReader {
	return &fakeReader{
		ids: []string{"a", "b", "c", "d", "e"},
		raw: map[string]string{
			"a": `{"mediaType":"bundle","n":1}`,
			// Stored pretty-printed: it is one line all the same.
			"b": "{\n  \"mediaType\": \"bundle\",\n  \"n\": 2,\n  \"payload\": \"a b\"\n}\n",
			"c": `{"n":3}`,
			"d": `{"n":4}`,
			"e": `{"n":5}`,
			"x": `not json`,
		},
	}
}

func TestWriteJSONL(t *testing.T) {
	for _, tc := range []struct {
		name    string
		req     jsonlRequest
		want    string
		mustErr string
	}{
		{
			name: "those named, in the order given",
			req:  jsonlRequest{IDs: []string{"c", "a"}},
			want: `{"n":3}` + "\n" + `{"mediaType":"bundle","n":1}` + "\n",
		},
		{
			name: "one named twice is written once",
			req:  jsonlRequest{IDs: []string{"a", "c", "a"}},
			want: `{"mediaType":"bundle","n":1}` + "\n" + `{"n":3}` + "\n",
		},
		{
			name: "a pretty-printed one is one line, its values as they were",
			req:  jsonlRequest{IDs: []string{"b"}},
			want: `{"mediaType":"bundle","n":2,"payload":"a b"}` + "\n",
		},
		{
			name: "every page of a listing",
			req:  jsonlRequest{Filters: &client.Filters{PredicateType: "any"}},
			want: `{"mediaType":"bundle","n":1}` + "\n" + `{"mediaType":"bundle","n":2,"payload":"a b"}` + "\n" +
				`{"n":3}` + "\n" + `{"n":4}` + "\n" + `{"n":5}` + "\n",
		},
		{
			name: "a listing up to a limit",
			req:  jsonlRequest{Filters: &client.Filters{}, Limit: 3},
			want: `{"mediaType":"bundle","n":1}` + "\n" + `{"mediaType":"bundle","n":2,"payload":"a b"}` + "\n" + `{"n":3}` + "\n",
		},
		{
			name: "the predicates",
			req:  jsonlRequest{IDs: []string{"a", "b"}, Predicate: true},
			want: `{"predicate of":"a"}` + "\n" + `{"predicate of":"b"}` + "\n",
		},
		{
			name:    "one that is not there stops it, after those before",
			req:     jsonlRequest{IDs: []string{"a", "nope", "c"}},
			want:    `{"mediaType":"bundle","n":1}` + "\n",
			mustErr: "getting attestation nope",
		},
		{
			name:    "one that is not JSON is not written",
			req:     jsonlRequest{IDs: []string{"x"}},
			mustErr: "attestation x is not JSON",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			written, err := writeJSONL(t.Context(), &out, newFakeReader(), &tc.req)
			if tc.mustErr == "" && err != nil {
				t.Fatal(err)
			}
			if tc.mustErr != "" && (err == nil || !strings.Contains(err.Error(), tc.mustErr)) {
				t.Fatalf("error = %v, want one about %q", err, tc.mustErr)
			}
			if out.String() != tc.want {
				t.Errorf("wrote\n%s\nwant\n%s", out.String(), tc.want)
			}
			if lines := strings.Count(out.String(), "\n"); written != lines {
				t.Errorf("written = %d, lines = %d", written, lines)
			}
		})
	}
}

// TestWriteJSONLAsksNoMoreThanTheLimit checks a limit is what the listing
// is asked for, and that nothing past it is fetched.
func TestWriteJSONLAsksNoMoreThanTheLimit(t *testing.T) {
	f := newFakeReader()
	var out bytes.Buffer
	if _, err := writeJSONL(t.Context(), &out, f, &jsonlRequest{Filters: &client.Filters{}, Limit: 3}); err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(f.pages); got != "[3 1]" {
		t.Errorf("limits asked for = %s, want [3 1]", got)
	}
	if got := strings.Join(f.gets, ""); got != "abc" {
		t.Errorf("fetched %s, want abc", got)
	}
}
