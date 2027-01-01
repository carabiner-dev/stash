package client

import (
	"fmt"
	"net/url"
	"strconv"
	"time"
)

// Filters represents query filters for listing attestations.
type Filters struct {
	// PredicateType filters by predicate type.
	PredicateType string

	// SubjectName filters by exact subject name.
	SubjectName string

	// SubjectDigest filters by subject digest (algorithm -> value).
	SubjectDigest map[string]string

	// ExactDigestAlgorithm matches each digest of SubjectDigest under the
	// algorithm it names and no other. Unset, the id of a git object and
	// the plain hash it is are the same digest: sha1:abc also matches a
	// subject stated as gitCommit:abc (or as a tree, a blob or a tag), and
	// the reverse.
	ExactDigestAlgorithm bool

	// SubjectURI filters by exact subject URI.
	SubjectURI string

	// SubjectAnnotations filters by the annotations of a subject (key ->
	// value): the subject carries every one, with exactly that value. Only
	// annotations whose value is a string can be matched.
	SubjectAnnotations map[string]string

	// SubjectNameRegex filters by subject name regex (max 256 chars).
	SubjectNameRegex string

	// SubjectURIRegex filters by subject URI regex (max 256 chars).
	SubjectURIRegex string

	// SignerIdentity filters by signer identity.
	SignerIdentity string

	// SignedOnly filters to only signed attestations.
	SignedOnly bool

	// ValidatedOnly filters to only validated attestations.
	ValidatedOnly bool

	// CreatedSince is the inclusive lower bound on when the attestation was
	// stored; the zero time means no lower bound.
	CreatedSince time.Time

	// CreatedUntil is the inclusive upper bound on when the attestation was
	// stored; the zero time means no upper bound.
	CreatedUntil time.Time
}

// Cursor represents pagination cursor.
type Cursor struct {
	// Limit is the maximum number of results to return (default 50, max 1000).
	Limit int

	// Token is the pagination cursor token.
	Token string
}

// toQueryParams converts filters and cursor to URL query parameters.
func (f *Filters) toQueryParams(cursor *Cursor) url.Values {
	params := url.Values{}

	if f != nil {
		if f.PredicateType != "" {
			params.Set("predicate_type", f.PredicateType)
		}
		if f.SubjectName != "" {
			params.Set("subject.name", f.SubjectName)
		}
		for algo, value := range f.SubjectDigest {
			params.Set("subject.digest."+algo, value)
		}
		if f.ExactDigestAlgorithm {
			params.Set("exact_digest_algorithm", "true")
		}
		if f.SubjectURI != "" {
			params.Set("subject.uri", f.SubjectURI)
		}
		for key, value := range f.SubjectAnnotations {
			params.Set("subject.annotation."+key, value)
		}
		if f.SubjectNameRegex != "" {
			params.Set("subject_regex.name", f.SubjectNameRegex)
		}
		if f.SubjectURIRegex != "" {
			params.Set("subject_regex.uri", f.SubjectURIRegex)
		}
		if f.SignerIdentity != "" {
			params.Set("signer_identity", f.SignerIdentity)
		}
		if f.SignedOnly {
			params.Set("signed", "true")
		}
		if f.ValidatedOnly {
			params.Set("validated", "true")
		}
		if !f.CreatedSince.IsZero() {
			params.Set("created_since", f.CreatedSince.UTC().Format(time.RFC3339Nano))
		}
		if !f.CreatedUntil.IsZero() {
			params.Set("created_until", f.CreatedUntil.UTC().Format(time.RFC3339Nano))
		}
	}

	if cursor != nil {
		if cursor.Limit > 0 {
			params.Set("limit", strconv.Itoa(cursor.Limit))
		}
		if cursor.Token != "" {
			params.Set("cursor", cursor.Token)
		}
	}

	return params
}

// Attestation represents an attestation metadata.
type Attestation struct {
	ID                   string     `json:"id"`
	OrgID                string     `json:"org_id"`
	Namespace            string     `json:"namespace"`
	ContentHash          string     `json:"content_hash"`
	PredicateHash        string     `json:"predicate_hash"`
	PredicateType        string     `json:"predicate_type"`
	Signed               bool       `json:"signed"`
	Validated            bool       `json:"validated"`
	ValidationError      string     `json:"validation_error,omitempty"`
	SignerIdentities     []string   `json:"signer_identities,omitempty"`
	Subjects             []Subject  `json:"subjects,omitempty"`
	CreatedAt            time.Time  `json:"created_at"`
	PredicateTimestamp   *time.Time `json:"predicate_timestamp,omitempty"`
	UpdatedAt            time.Time  `json:"updated_at"`
	RawStoragePath       string     `json:"raw_storage_path,omitempty"`
	PredicateStoragePath string     `json:"predicate_storage_path,omitempty"`
	// Metadata is what the store keeps beside the attestation, nil when
	// its uploader gave none.
	Metadata *Metadata `json:"metadata,omitempty"`
}

// Metadata is what the store keeps about an attestation that the
// attestation does not say of itself. It is beside the envelope, never
// inside it: no signature covers it. It is the uploader's word, given with
// the upload that first stores the attestation; uploading the same
// attestation again does not change it.
type Metadata struct {
	// Origin is where the attestation was before it was uploaded, when the
	// uploader did not make it but found it.
	Origin *Origin `json:"origin,omitempty"`
	// Annotations are whatever else the uploader records about it.
	Annotations map[string]string `json:"annotations,omitempty"`
}

// Origin is where an attestation was found.
type Origin struct {
	// Type is the kind of place, in the uploader's words: "release",
	// "note", "oci".
	Type string `json:"type,omitempty"`
	// URI is the place itself.
	URI string `json:"uri,omitempty"`
	// RetrievedAt is when it was read from there.
	RetrievedAt *time.Time `json:"retrieved_at,omitempty"`
}

// IsZero reports whether the metadata says nothing.
func (m *Metadata) IsZero() bool {
	return m == nil || (m.Origin.isZero() && len(m.Annotations) == 0)
}

func (o *Origin) isZero() bool {
	return o == nil || (o.Type == "" && o.URI == "" && o.RetrievedAt == nil)
}

// checkUploadMetadata refuses a list of metadata that does not pair with
// the attestations: it is empty, or has one entry for each.
func checkUploadMetadata(attestations [][]byte, metadata []*Metadata) error {
	if len(metadata) != 0 && len(metadata) != len(attestations) {
		return fmt.Errorf("metadata for %d attestations given with %d: give none, or one for each", len(metadata), len(attestations))
	}
	return nil
}

// Subject represents an attestation subject.
type Subject struct {
	Name             string            `json:"name"`
	DigestAlgorithm  string            `json:"digest_algorithm"`
	DigestValue      string            `json:"digest_value"`
	URI              string            `json:"uri,omitempty"`
	DownloadLocation string            `json:"download_location,omitempty"`
	MediaType        string            `json:"media_type,omitempty"`
	Annotations      map[string]string `json:"annotations,omitempty"`
}

// Namespace represents a namespace for organizing attestations.
type Namespace struct {
	ID    int64  `json:"id"`
	OrgID string `json:"org_id"`
	Name  string `json:"name"`
	// Public opens the namespace's attestations to anyone: reads pass for a
	// caller with no token, and for one whose token holds no permission on
	// the organization. Nothing else is public.
	Public bool `json:"public"`
	// AttestationCount and PolicyCount are how many documents the namespace
	// holds; nil when the listing did not ask for counts.
	AttestationCount *int64    `json:"attestation_count,omitempty"`
	PolicyCount      *int64    `json:"policy_count,omitempty"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
}

// AttestationList represents a list of attestations with pagination.
type AttestationList struct {
	Attestations []*Attestation `json:"attestations"`
	NextCursor   string         `json:"next_cursor,omitempty"`
	Total        int            `json:"total,omitempty"`
}

// UploadResult represents the result of uploading an attestation.
type UploadResult struct {
	AttestationID string `json:"attestation_id"`
	ContentHash   string `json:"content_hash"`
	Existed       bool   `json:"existed"`
	Error         string `json:"error,omitempty"`
}

// PublicKey represents a public key.
type PublicKey struct {
	ID        string    `json:"id"`
	OrgID     string    `json:"org_id"`
	KeyID     string    `json:"key_id"`
	Algorithm string    `json:"algorithm"`
	CreatedAt time.Time `json:"created_at"`
}

// Policy is the metadata of one version of a policy lineage. A lineage — keyed
// by (org, namespace, lineage_id) — is an append-only sequence of policy
// documents. Version is the revision a document is of: the version it declares,
// numbered from 1, or 0 for one that declares none.
type Policy struct {
	LineageID        string    `json:"lineage_id"`
	Version          int64     `json:"version"`
	DocumentKind     string    `json:"document_kind"`
	ContentHash      string    `json:"content_hash"`
	PredicateType    string    `json:"predicate_type,omitempty"`
	Signed           bool      `json:"signed"`
	Validated        bool      `json:"validated"`
	ValidationError  string    `json:"validation_error,omitempty"`
	SignerIdentities []string  `json:"signer_identities,omitempty"`
	CreatedAt        time.Time `json:"created_at"`
}

// PolicyResult is the outcome of storing one policy document.
type PolicyResult struct {
	LineageID        string   `json:"lineage_id"`
	Version          int64    `json:"version"`
	DocumentKind     string   `json:"document_kind"`
	ContentHash      string   `json:"content_hash"`
	Signed           bool     `json:"signed"`
	Validated        bool     `json:"validated"`
	SignerIdentities []string `json:"signer_identities,omitempty"`
	// Existed is true when the exact document was already the lineage head, so the
	// upload was an idempotent no-op rather than a new version.
	Existed bool `json:"existed"`
	// Error is set when this document was rejected.
	Error string `json:"error,omitempty"`
}
