// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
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
	Namespace        string
	PredicateType    string
	SubjectName      string
	SubjectURI       string
	SubjectNameRegex string
	SubjectURIRegex  string
	SubjectDigest    []string // Raw digest strings in format "algo:value"
	// SubjectAnnotation are annotations of a subject, "key=value".
	SubjectAnnotation []string
	SignerIdentity    string
	SignedOnly        bool
	ValidatedOnly     bool
	Limit             int
	Cursor            string
	JSON              bool
}

var defaultListOptions = ListOptions{
	ClientOptions:    DefaultClientOptions,
	Namespace:        "",
	PredicateType:    "",
	SubjectName:      "",
	SubjectURI:       "",
	SubjectNameRegex: "",
	SubjectURIRegex:  "",
	SubjectDigest:    nil,
	SignerIdentity:   "",
	Limit:            50,
	Cursor:           "",
	JSON:             false,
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
	cmd.Flags().StringVarP(&lo.Namespace, "namespace", "n", "", "Namespace to list from (default: empty)")
	cmd.Flags().StringVar(&lo.PredicateType, "predicate-type", "", "Filter by predicate type")
	cmd.Flags().StringVar(&lo.SubjectName, "subject.name", "", "Filter by exact subject name")
	cmd.Flags().StringVar(&lo.SubjectURI, "subject.uri", "", "Filter by exact subject URI")
	cmd.Flags().StringVar(&lo.SubjectNameRegex, "subject-regex.name", "", "Filter by subject name regex (max 256 chars)")
	cmd.Flags().StringVar(&lo.SubjectURIRegex, "subject-regex.uri", "", "Filter by subject URI regex (max 256 chars)")
	cmd.Flags().StringSliceVar(&lo.SubjectDigest, "subject.digest", nil, "Filter by subject digest (algo:value, can be repeated)")
	cmd.Flags().StringArrayVar(&lo.SubjectAnnotation, "subject.annotation", nil, "Filter by an annotation of a subject (key=value, can be repeated)")
	cmd.Flags().StringVar(&lo.SignerIdentity, "signer", "", "Filter by signer identity")
	cmd.Flags().BoolVar(&lo.SignedOnly, "signed", false, "Show only signed attestations")
	cmd.Flags().BoolVar(&lo.ValidatedOnly, "validated", false, "Show only validated attestations")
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

			// Parse subject digests from "algo:value" format
			var subjectDigest map[string]string
			if len(opts.SubjectDigest) > 0 {
				subjectDigest = make(map[string]string)
				for _, digest := range opts.SubjectDigest {
					parts := strings.SplitN(digest, ":", 2)
					if len(parts) != 2 {
						return fmt.Errorf("invalid digest format %q: expected algo:value", digest)
					}
					subjectDigest[parts[0]] = parts[1]
				}
			}

			// Parse subject annotations from "key=value" format
			var subjectAnnotations map[string]string
			for _, annotation := range opts.SubjectAnnotation {
				key, value, found := strings.Cut(annotation, "=")
				if !found || key == "" {
					return fmt.Errorf("invalid annotation format %q: expected key=value", annotation)
				}
				if subjectAnnotations == nil {
					subjectAnnotations = make(map[string]string)
				}
				subjectAnnotations[key] = value
			}

			// Build filters
			filters := &client.Filters{
				SubjectAnnotations: subjectAnnotations,
				PredicateType:      opts.PredicateType,
				SubjectName:        opts.SubjectName,
				SubjectURI:         opts.SubjectURI,
				SubjectNameRegex:   opts.SubjectNameRegex,
				SubjectURIRegex:    opts.SubjectURIRegex,
				SubjectDigest:      subjectDigest,
				SignerIdentity:     opts.SignerIdentity,
				SignedOnly:         opts.SignedOnly,
				ValidatedOnly:      opts.ValidatedOnly,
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
