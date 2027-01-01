// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/carabiner-dev/command"
	"github.com/spf13/cobra"
)

var _ command.OptionsSet = (*GetOptions)(nil)

// GetOptions holds the options for the get command.
type GetOptions struct {
	ClientOptions
	// FilterOptions select the attestations to write when none is named.
	FilterOptions
	// Namespace is the namespace the attestation is stored in; empty is
	// the default namespace.
	Namespace string
	// Raw writes the one attestation named byte for byte as it is stored,
	// in place of a line of JSON.
	Raw bool
	// Predicate writes each attestation's predicate in place of the
	// attestation.
	Predicate bool
	// Info writes what the store knows of the one attestation named,
	// followed by the attestation and its predicate, to be read by a
	// person.
	Info bool
	// Limit is the most attestations written for a filter; zero is all of
	// them.
	Limit int
}

var defaultGetOptions = GetOptions{
	ClientOptions: DefaultClientOptions,
	Raw:           false,
	Predicate:     false,
}

func (o *GetOptions) Validate() error {
	return errors.Join(
		o.ClientOptions.Validate(),
	)
}

func (o *GetOptions) Config() *command.OptionsSetConfig {
	return nil
}

func (o *GetOptions) AddFlags(cmd *cobra.Command) {
	o.ClientOptions.AddFlags(cmd)
	o.FilterOptions.AddFlags(cmd)
	cmd.Flags().IntVar(&o.Limit, "limit", 0, "Most attestations to write for a filter (default: all that match)")
	cmd.Flags().StringVarP(&o.Namespace, "namespace", "n", "", "Namespace the attestation is in (default: empty)")
	cmd.Flags().BoolVar(&o.Raw, "raw", false, "Write the attestation byte for byte as it is stored (one attestation)")
	cmd.Flags().BoolVar(&o.Predicate, "predicate", false, "Write the predicates in place of the attestations")
	cmd.Flags().BoolVar(&o.Info, "info", false, "Write what the store knows of the attestation, then it and its predicate (one attestation)")
}

// AddGet adds the get command to the parent.
func AddGet(parent *cobra.Command) {
	opts := defaultGetOptions
	cmd := &cobra.Command{
		Use:   "get [attestation-id|hash]...",
		Short: "Get attestations from Stash",
		Long: `Get attestations from the Stash server: those named by ID or hash, or
every one the filters of "stash list" match.

Attestations are written as JSON Lines: each one on a line of its own, in
the order they are named or were stored, whether there is one or many. An
attestation is written as it is stored but for the white space between its
values; what is signed is inside it and is not touched. The output can be
kept as a file, pushed again with "stash push" and read by anything that
takes attestations in JSON Lines. Only attestations are written to the
output: how many there were goes to the error stream.

Use --predicate to write the predicates in place of the attestations.
Use --raw to write one attestation byte for byte as it is stored.
Use --info to read what the store knows of one attestation, followed by
the attestation and its predicate.

Examples:
  # Get an attestation
  stash get abc123

  # Get several into one file
  stash get abc123 def456 > attestations.jsonl

  # Get everything about a commit into one file
  stash get --subject.digest sha1:a1b2c3... > commit.jsonl

  # Get the SBOMs of an image
  stash get --subject.digest sha256:a1b2c3... --predicate-type https://spdx.dev/Document/v3 --predicate

  # Get by content hash
  stash get sha256:a1b2c3...

  # Get by predicate hash
  stash get predicate:sha256:d4e5f6...

  # Get one stored in a namespace
  stash get abc123 --namespace project:widgets

  # Get one byte for byte as it is stored
  stash get abc123 --raw

  # Read about one
  stash get abc123 --info`,
		PreRunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 && !opts.Any() {
				return errors.New("name an attestation or give a filter")
			}
			if len(args) > 0 && opts.Any() {
				return errors.New("name the attestations or give filters, not both")
			}
			if (opts.Raw || opts.Info) && len(args) != 1 {
				return errors.New("--raw and --info are of one attestation: name one")
			}
			if (opts.Raw && opts.Predicate) || (opts.Raw && opts.Info) || (opts.Info && opts.Predicate) {
				return errors.New("--raw, --predicate and --info cannot be used together")
			}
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

			// JSON Lines, unless one attestation is asked for as it is
			// stored or to be read about.
			if !opts.Raw && !opts.Info {
				filters, err := opts.Filters()
				if err != nil {
					return err
				}
				written, err := writeJSONL(cmd.Context(), cmd.OutOrStdout(), c, &jsonlRequest{
					OrgID:     orgID,
					Namespace: opts.Namespace,
					IDs:       args,
					Filters:   filters,
					Limit:     opts.Limit,
					Predicate: opts.Predicate,
				})
				fmt.Fprintf(cmd.ErrOrStderr(), "%d attestation(s) written\n", written) //nolint:errcheck // a note
				return err
			}

			id := args[0]

			// Handle --raw flag
			if opts.Raw {
				data, err := c.GetAttestationRaw(cmd.Context(), orgID, opts.Namespace, id)
				if err != nil {
					return fmt.Errorf("getting attestation: %w", err)
				}
				// The bytes as they are stored, with nothing added.
				if _, err := cmd.OutOrStdout().Write(data); err != nil {
					return fmt.Errorf("writing attestation: %w", err)
				}
				return nil
			}

			// Get full attestation
			attestation, raw, predicate, err := c.GetAttestation(cmd.Context(), orgID, opts.Namespace, id)
			if err != nil {
				return fmt.Errorf("getting attestation: %w", err)
			}

			// Print metadata
			fmt.Printf("Attestation ID:    %s\n", attestation.ID)
			fmt.Printf("Org ID:            %s\n", attestation.OrgID)
			fmt.Printf("Content Hash:      %s\n", attestation.ContentHash)
			fmt.Printf("Predicate Hash:    %s\n", attestation.PredicateHash)
			fmt.Printf("Predicate Type:    %s\n", attestation.PredicateType)
			fmt.Printf("Signed:            %v\n", attestation.Signed)
			fmt.Printf("Validated:         %v\n", attestation.Validated)
			if attestation.ValidationError != "" {
				fmt.Printf("Validation Error:  %s\n", attestation.ValidationError)
			}
			if len(attestation.SignerIdentities) > 0 {
				fmt.Printf("Signer Identities: %v\n", attestation.SignerIdentities)
			}
			fmt.Printf("Created At:        %s\n", attestation.CreatedAt.Format("2006-01-02 15:04:05 MST"))
			if attestation.PredicateTimestamp != nil {
				fmt.Printf("Predicate Time:    %s\n", attestation.PredicateTimestamp.Format("2006-01-02 15:04:05 MST"))
			}
			fmt.Printf("Updated At:        %s\n", attestation.UpdatedAt.Format("2006-01-02 15:04:05 MST"))

			// Print subjects
			if len(attestation.Subjects) > 0 {
				fmt.Printf("\nSubjects (%d):\n", len(attestation.Subjects))
				for i, subject := range attestation.Subjects {
					fmt.Printf("  %d. %s\n", i+1, subject.Name)
					fmt.Printf("     Digest: %s:%s\n", subject.DigestAlgorithm, subject.DigestValue)
					if subject.URI != "" {
						fmt.Printf("     URI: %s\n", subject.URI)
					}
				}
			}

			// Print raw attestation
			fmt.Println("\n=== Raw Attestation ===")
			printIndentedJSON(raw)

			// Print predicate
			fmt.Println("\n=== Predicate ===")
			printIndentedJSON(predicate)

			return nil
		},
	}

	opts.AddFlags(cmd)
	parent.AddCommand(cmd)
}

// printIndentedJSON prints data as indented JSON, falling back to the
// raw bytes when they are not valid JSON.
func printIndentedJSON(data []byte) {
	var buf bytes.Buffer
	if err := json.Indent(&buf, data, "", "  "); err != nil {
		fmt.Println(string(data))
		return
	}
	fmt.Println(buf.String())
}
