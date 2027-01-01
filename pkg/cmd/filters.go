// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/carabiner-dev/stash/pkg/client"
)

// FilterOptions are the flags that select attestations: the commands that
// list them and the ones that read those that match share them.
type FilterOptions struct {
	PredicateType    string
	SubjectName      string
	SubjectURI       string
	SubjectNameRegex string
	SubjectURIRegex  string
	SubjectDigest    []string // Raw digest strings in format "algo:value"
	// ExactDigestAlgorithm matches a digest under the algorithm given alone.
	ExactDigestAlgorithm bool
	// SubjectAnnotation are annotations of a subject, "key=value".
	SubjectAnnotation []string
	SignerIdentity    string
	SignedOnly        bool
	ValidatedOnly     bool
}

// AddFlags adds the filter flags to a command.
func (fo *FilterOptions) AddFlags(cmd *cobra.Command) {
	cmd.Flags().StringVar(&fo.PredicateType, "predicate-type", "", "Filter by predicate type")
	cmd.Flags().StringVar(&fo.SubjectName, "subject.name", "", "Filter by exact subject name")
	cmd.Flags().StringVar(&fo.SubjectURI, "subject.uri", "", "Filter by exact subject URI")
	cmd.Flags().StringVar(&fo.SubjectNameRegex, "subject-regex.name", "", "Filter by subject name regex (max 256 chars)")
	cmd.Flags().StringVar(&fo.SubjectURIRegex, "subject-regex.uri", "", "Filter by subject URI regex (max 256 chars)")
	cmd.Flags().StringSliceVar(&fo.SubjectDigest, "subject.digest", nil, "Filter by subject digest (algo:value, can be repeated)")
	cmd.Flags().BoolVar(&fo.ExactDigestAlgorithm, "exact-digest-algorithm", false, "Match a subject digest under the algorithm given alone (by default a git object's id and the plain hash it is match each other: sha1:abc and gitCommit:abc)")
	cmd.Flags().StringArrayVar(&fo.SubjectAnnotation, "subject.annotation", nil, "Filter by an annotation of a subject (key=value, can be repeated)")
	cmd.Flags().StringVar(&fo.SignerIdentity, "signer", "", "Filter by signer identity")
	cmd.Flags().BoolVar(&fo.SignedOnly, "signed", false, "Show only signed attestations")
	cmd.Flags().BoolVar(&fo.ValidatedOnly, "validated", false, "Show only validated attestations")
}

// Any says if a filter was given.
func (fo *FilterOptions) Any() bool {
	return fo.PredicateType != "" || fo.SubjectName != "" || fo.SubjectURI != "" ||
		fo.SubjectNameRegex != "" || fo.SubjectURIRegex != "" ||
		len(fo.SubjectDigest) > 0 || len(fo.SubjectAnnotation) > 0 ||
		fo.SignerIdentity != "" || fo.SignedOnly || fo.ValidatedOnly
}

// Filters reads the flags into the filters the client takes.
func (fo *FilterOptions) Filters() (*client.Filters, error) {
	// Parse subject digests from "algo:value" format
	var subjectDigest map[string]string
	if len(fo.SubjectDigest) > 0 {
		subjectDigest = make(map[string]string)
		for _, digest := range fo.SubjectDigest {
			parts := strings.SplitN(digest, ":", 2)
			if len(parts) != 2 {
				return nil, fmt.Errorf("invalid digest format %q: expected algo:value", digest)
			}
			subjectDigest[parts[0]] = parts[1]
		}
	}

	// Parse subject annotations from "key=value" format
	var subjectAnnotations map[string]string
	for _, annotation := range fo.SubjectAnnotation {
		key, value, found := strings.Cut(annotation, "=")
		if !found || key == "" {
			return nil, fmt.Errorf("invalid annotation format %q: expected key=value", annotation)
		}
		if subjectAnnotations == nil {
			subjectAnnotations = make(map[string]string)
		}
		subjectAnnotations[key] = value
	}

	return &client.Filters{
		SubjectAnnotations: subjectAnnotations,
		PredicateType:      fo.PredicateType,
		SubjectName:        fo.SubjectName,
		SubjectURI:         fo.SubjectURI,
		SubjectNameRegex:   fo.SubjectNameRegex,
		SubjectURIRegex:    fo.SubjectURIRegex,
		SubjectDigest:      subjectDigest,
		SignerIdentity:     fo.SignerIdentity,
		SignedOnly:         fo.SignedOnly,
		ValidatedOnly:      fo.ValidatedOnly,

		ExactDigestAlgorithm: fo.ExactDigestAlgorithm,
	}, nil
}
