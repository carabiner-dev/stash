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
	// Namespace is the namespace the attestation is stored in; empty is
	// the default namespace.
	Namespace string
	Raw       bool
	Predicate bool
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
	cmd.Flags().StringVarP(&o.Namespace, "namespace", "n", "", "Namespace the attestation is in (default: empty)")
	cmd.Flags().BoolVar(&o.Raw, "raw", false, "Return only raw attestation JSON")
	cmd.Flags().BoolVar(&o.Predicate, "predicate", false, "Return only predicate JSON")
}

// AddGet adds the get command to the parent.
func AddGet(parent *cobra.Command) {
	opts := defaultGetOptions
	cmd := &cobra.Command{
		Use:   "get <attestation-id|hash>",
		Short: "Get an attestation from Stash",
		Long: `Get an attestation by ID or hash from the Stash server.

By default, returns both the attestation metadata, raw JSON, and predicate JSON.
Use --raw to get only the raw attestation JSON.
Use --predicate to get only the predicate JSON.

Examples:
  # Get attestation with metadata
  stash get abc123

  # Get only raw attestation
  stash get abc123 --raw

  # Get only predicate
  stash get abc123 --predicate

  # Get by content hash
  stash get sha256:a1b2c3...

  # Get by predicate hash
  stash get predicate:sha256:d4e5f6...

  # Get one stored in a namespace
  stash get abc123 --namespace project:widgets`,
		Args: cobra.ExactArgs(1),
		PreRunE: func(cmd *cobra.Command, args []string) error {
			return opts.Validate()
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			id := args[0]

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

			// Handle --raw flag
			if opts.Raw {
				data, err := c.GetAttestationRaw(cmd.Context(), orgID, opts.Namespace, id)
				if err != nil {
					return fmt.Errorf("getting attestation: %w", err)
				}
				fmt.Println(string(data))
				return nil
			}

			// Handle --predicate flag
			if opts.Predicate {
				data, err := c.GetAttestationPredicate(cmd.Context(), orgID, opts.Namespace, id)
				if err != nil {
					return fmt.Errorf("getting predicate: %w", err)
				}
				fmt.Println(string(data))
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
