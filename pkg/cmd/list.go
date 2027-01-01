// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/carabiner-dev/command"
	"github.com/spf13/cobra"

	"github.com/carabiner-dev/stash/pkg/client"
)

// cmdNameList names the "list" subcommand; the policy and publickey command
// trees reuse it for theirs.
const cmdNameList = "list"

var _ command.OptionsSet = (*ListOptions)(nil)

// ListOptions holds the options for the list command.
type ListOptions struct {
	ClientOptions
	FilterOptions
	Namespace string
	Limit     int
	Cursor    string
	JSON      bool
}

var defaultListOptions = ListOptions{
	ClientOptions: DefaultClientOptions,
	Limit:         50,
}

func (lo *ListOptions) Validate() error {
	return errors.Join(
		lo.ClientOptions.Validate(),
	)
}

func (lo *ListOptions) Config() *command.OptionsSetConfig {
	return nil
}

func (lo *ListOptions) AddFlags(cmd *cobra.Command) {
	lo.ClientOptions.AddFlags(cmd)
	lo.FilterOptions.AddFlags(cmd)
	cmd.Flags().StringVarP(&lo.Namespace, "namespace", "n", "", "Namespace to list from (default: empty)")
	cmd.Flags().IntVar(&lo.Limit, "limit", 50, "Maximum number of results (max 1000)")
	cmd.Flags().StringVar(&lo.Cursor, "cursor", "", "Pagination cursor token")
	cmd.Flags().BoolVar(&lo.JSON, "json", false, "Output as JSON")
}

// AddList adds the list command to the parent.
func AddList(parent *cobra.Command) {
	opts := defaultListOptions
	cmd := &cobra.Command{
		Use:   cmdNameList,
		Short: "List attestations from Stash",
		Long: `List attestations with optional filters and pagination.

Examples:
  # List all attestations
  stash list

  # Filter by predicate type
  stash list --predicate-type "https://slsa.dev/provenance/v1"

  # Filter by subject name
  stash list --subject.name "my-artifact"

  # Filter by subject digest
  stash list --subject.digest sha256:abc123def456

  # Filter by multiple digests
  stash list --subject.digest sha256:abc123 --subject.digest sha1:def456

  # Filter by subject URI with regex
  stash list --subject-regex.uri "pkg:.*"

  # Filter by signer identity
  stash list --signer "mailto:user@example.com"

  # Show only signed and validated attestations
  stash list --signed --validated

  # Pagination
  stash list --limit 50 --cursor <token>

  # Output as JSON
  stash list --json`,
		PreRunE: func(cmd *cobra.Command, args []string) error {
			return opts.Validate()
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			// Get organization ID
			orgID, err := opts.GetOrg()
			if err != nil {
				return err
			}

			// Get client
			c, cleanup, err := opts.NewClient(cmd.Context(), orgID, opts.Namespace)
			if err != nil {
				return fmt.Errorf("creating client: %w", err)
			}
			defer cleanup()

			filters, err := opts.Filters()
			if err != nil {
				return err
			}

			cursor := &client.Cursor{
				Limit: opts.Limit,
				Token: opts.Cursor,
			}

			// List attestations
			result, err := c.ListAttestations(cmd.Context(), orgID, opts.Namespace, filters, cursor)
			if err != nil {
				return fmt.Errorf("listing attestations: %w", err)
			}

			// Output as JSON
			if opts.JSON {
				data, err := json.MarshalIndent(result, "", "  ")
				if err != nil {
					return fmt.Errorf("marshaling JSON: %w", err)
				}
				fmt.Println(string(data))
				return nil
			}

			// Output as table
			if len(result.Attestations) == 0 {
				fmt.Println("No attestations found")
				return nil
			}

			fmt.Printf("Found %d attestation(s)\n\n", len(result.Attestations))
			printListTable(os.Stdout, result.Attestations, time.Now())
			fmt.Println()

			if result.NextCursor != "" {
				fmt.Printf("Next page cursor: %s\n", result.NextCursor)
				fmt.Printf("To get next page, run: stash list --cursor %s\n", result.NextCursor)
			}

			if result.Total > 0 {
				fmt.Printf("Total attestations: %d\n", result.Total)
			}

			return nil
		},
	}

	opts.AddFlags(cmd)
	parent.AddCommand(cmd)
}
