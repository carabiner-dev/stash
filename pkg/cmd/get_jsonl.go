// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"

	"github.com/carabiner-dev/stash/pkg/client"
)

// jsonlPageSize is how many attestations a page of the listing asks for:
// the most the server gives.
const jsonlPageSize = 1000

// attestationReader is what writing attestations out needs of the client.
type attestationReader interface {
	ListAttestations(ctx context.Context, orgID, namespace string, filters *client.Filters, cursor *client.Cursor) (*client.AttestationList, error)
	GetAttestationRaw(ctx context.Context, orgID, namespace, id string) ([]byte, error)
	GetAttestationPredicate(ctx context.Context, orgID, namespace, id string) ([]byte, error)
}

// jsonlRequest says which attestations to write: those named, or with none
// named those the filters match.
type jsonlRequest struct {
	OrgID     string
	Namespace string
	IDs       []string
	Filters   *client.Filters
	// Limit is the most attestations written for a filter; zero is all.
	Limit int
	// Predicate writes each attestation's predicate in place of the
	// attestation as it is stored.
	Predicate bool
}

// writeJSONL writes attestations as JSON Lines, each on a line of its own,
// and returns how many it wrote. Those named are written in the order
// given, once each; those a filter matches in the order the server lists
// them, every page of it. An attestation is written as it is stored but
// for the white space between its values: what is signed is inside the
// envelope and is not touched.
func writeJSONL(ctx context.Context, w io.Writer, c attestationReader, req *jsonlRequest) (int, error) {
	written := 0
	seen := map[string]struct{}{}
	write := func(id string) error {
		if _, ok := seen[id]; ok {
			return nil
		}
		seen[id] = struct{}{}

		get := c.GetAttestationRaw
		if req.Predicate {
			get = c.GetAttestationPredicate
		}
		data, err := get(ctx, req.OrgID, req.Namespace, id)
		if err != nil {
			return fmt.Errorf("getting attestation %s: %w", id, err)
		}
		var line bytes.Buffer
		if err := json.Compact(&line, data); err != nil {
			return fmt.Errorf("attestation %s is not JSON: %w", id, err)
		}
		line.WriteByte('\n')
		if _, err := w.Write(line.Bytes()); err != nil {
			return fmt.Errorf("writing attestation %s: %w", id, err)
		}
		written++
		return nil
	}

	if len(req.IDs) > 0 {
		for _, id := range req.IDs {
			if err := write(id); err != nil {
				return written, err
			}
		}
		return written, nil
	}

	cursor := &client.Cursor{Limit: jsonlPageSize}
	for {
		if req.Limit > 0 && req.Limit-written < cursor.Limit {
			cursor.Limit = req.Limit - written
		}
		page, err := c.ListAttestations(ctx, req.OrgID, req.Namespace, req.Filters, cursor)
		if err != nil {
			return written, fmt.Errorf("listing attestations: %w", err)
		}
		for _, att := range page.Attestations {
			if req.Limit > 0 && written >= req.Limit {
				return written, nil
			}
			if err := write(att.ID); err != nil {
				return written, err
			}
		}
		// A page with nothing in it ends the listing, whatever cursor it
		// carries: asking again would not.
		if page.NextCursor == "" || len(page.Attestations) == 0 || (req.Limit > 0 && written >= req.Limit) {
			return written, nil
		}
		cursor.Token = page.NextCursor
	}
}
