// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"errors"
	"fmt"

	"github.com/carabiner-dev/command"
	"github.com/spf13/cobra"
)

var _ command.OptionsSet = (*VerifyOptions)(nil)

// VerifyOptions holds the options for the verify command.
type VerifyOptions struct {
	ClientOptions
	// Namespace is the namespace the attestation is stored in; empty is
	// the default namespace.
	Namespace string
}

var defaultVerifyOptions = VerifyOptions{
	ClientOptions: DefaultClientOptions,
}

func (o *VerifyOptions) Validate() error {
	return errors.Join(
		o.ClientOptions.Validate(),
	)
}

func (o *VerifyOptions) Config() *command.OptionsSetConfig {
	return nil
}

func (o *VerifyOptions) AddFlags(cmd *cobra.Command) {
	o.ClientOptions.AddFlags(cmd)
	cmd.Flags().StringVarP(&o.Namespace, "namespace", "n", "", "Namespace the attestation is in (default: empty)")
}

// AddVerify adds the verify command to the parent.
func AddVerify(parent *cobra.Command) {
	opts := defaultVerifyOptions
	cmd := &cobra.Command{
		Use:   "verify <attestation-id|hash>",
		Short: "Verify a stored attestation",
		Long: `Re-verify the signatures of a stored attestation.

This retrieves the attestation and checks its signatures against
the public keys stored in Stash.

Examples:
  # Verify an attestation
  stash verify abc123

  # Verify by hash
  stash verify sha256:a1b2c3...`,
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

			// Get attestation
			fmt.Printf("Retrieving attestation %s...\n", id)
			attestation, _, _, err := c.GetAttestation(cmd.Context(), orgID, opts.Namespace, id)
			if err != nil {
				return fmt.Errorf("retrieving attestation: %w", err)
			}

			// Display verification status
			fmt.Printf("\nAttestation: %s\n", attestation.ID)
			fmt.Printf("Predicate Type: %s\n", attestation.PredicateType)
			fmt.Printf("Signed: %v\n", attestation.Signed)
			fmt.Printf("Validated: %v\n", attestation.Validated)

			if !attestation.Signed {
				fmt.Println("\nAttestation is not signed")
				return nil
			}

			if attestation.ValidationError != "" {
				fmt.Printf("\nValidation failed: %s\n", attestation.ValidationError)
				return nil
			}

			if attestation.Validated {
				fmt.Println("\nAttestation signature is valid")
				if len(attestation.SignerIdentities) > 0 {
					fmt.Println("\nSigner identities:")
					for _, identity := range attestation.SignerIdentities {
						fmt.Printf("  - %s\n", identity)
					}
				}
			} else {
				fmt.Println("\nAttestation signature could not be validated (no public keys available)")
			}

			return nil
		},
	}

	opts.AddFlags(cmd)
	parent.AddCommand(cmd)
}
