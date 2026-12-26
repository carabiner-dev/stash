// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"errors"
	"fmt"

	"github.com/carabiner-dev/command"
	"github.com/spf13/cobra"
)

var _ command.OptionsSet = (*UpdateOptions)(nil)

// UpdateOptions holds the options for the update command.
type UpdateOptions struct {
	ClientOptions
	// Namespace is the namespace the attestation is stored in; empty is
	// the default namespace.
	Namespace string
}

var defaultUpdateOptions = UpdateOptions{
	ClientOptions: DefaultClientOptions,
}

func (o *UpdateOptions) Validate() error {
	return errors.Join(
		o.ClientOptions.Validate(),
	)
}

func (o *UpdateOptions) Config() *command.OptionsSetConfig {
	return nil
}

func (o *UpdateOptions) AddFlags(cmd *cobra.Command) {
	o.ClientOptions.AddFlags(cmd)
	cmd.Flags().StringVarP(&o.Namespace, "namespace", "n", "", "Namespace the attestation is in (default: empty)")
}

// AddUpdate adds the update command to the parent.
func AddUpdate(parent *cobra.Command) {
	opts := defaultUpdateOptions
	cmd := &cobra.Command{
		Use:   "update <attestation-id>",
		Short: "Update an attestation (not implemented)",
		Long: `Update attestation metadata.

Note: This operation is not currently implemented by the server.

Examples:
  # Attempt to update an attestation
  stash update abc123`,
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

			// Attempt update (will return NOT_IMPLEMENTED)
			updates := map[string]interface{}{}
			if err := c.UpdateAttestation(cmd.Context(), orgID, opts.Namespace, id, updates); err != nil {
				return fmt.Errorf("updating attestation: %w", err)
			}

			fmt.Println("Attestation updated successfully")

			return nil
		},
	}

	opts.AddFlags(cmd)
	parent.AddCommand(cmd)
}
