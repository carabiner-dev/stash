package client

import (
	"net/url"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	stashv1 "github.com/carabiner-dev/stash/api/carabiner/stash/v1"
)

// protoToAttestation converts a proto Attestation to client Attestation.
func protoToAttestation(pb *stashv1.Attestation) *Attestation {
	if pb == nil {
		return nil
	}

	att := &Attestation{
		ID:               pb.GetAttestationId(),
		OrgID:            "", // TODO: Add to proto definition
		Namespace:        "", // TODO: Add to proto definition
		ContentHash:      pb.GetContentHash(),
		PredicateHash:    pb.GetPredicateHash(),
		PredicateType:    pb.GetPredicateType(),
		Signed:           pb.GetSigned(),
		Validated:        pb.GetValidated(),
		ValidationError:  pb.GetValidationError(),
		SignerIdentities: pb.GetSignerIdentities(),
	}

	if pb.GetCreatedAt() != nil {
		att.CreatedAt = pb.GetCreatedAt().AsTime()
	}
	if pb.GetUpdatedAt() != nil {
		att.UpdatedAt = pb.GetUpdatedAt().AsTime()
	}
	if pb.GetPredicateTimestamp() != nil {
		t := pb.GetPredicateTimestamp().AsTime()
		att.PredicateTimestamp = &t
	}

	att.Metadata = protoToMetadata(pb.GetMetadata())

	// Convert subjects
	att.Subjects = make([]Subject, 0, len(pb.GetSubjects()))
	for _, s := range pb.GetSubjects() {
		annotations := make(map[string]string)
		for k, v := range s.GetAnnotations() {
			if v != nil {
				annotations[k] = annotationString(v)
			}
		}

		// Proto has digest as map, client stores each algo separately
		for algo, value := range s.GetDigest() {
			att.Subjects = append(att.Subjects, Subject{
				Name:             s.GetName(),
				DigestAlgorithm:  algo,
				DigestValue:      value,
				URI:              s.GetUri(),
				DownloadLocation: s.GetDownloadLocation(),
				MediaType:        s.GetMediaType(),
				Annotations:      annotations,
			})
		}
	}

	return att
}

// protoToMetadata converts what the store keeps beside an attestation; nil
// when it keeps nothing.
func protoToMetadata(pb *stashv1.Metadata) *Metadata {
	if pb == nil {
		return nil
	}
	m := &Metadata{Annotations: pb.GetAnnotations()}
	if o := pb.GetOrigin(); o != nil {
		m.Origin = &Origin{Type: o.GetType(), URI: o.GetUri()}
		if o.GetRetrievedAt() != nil {
			t := o.GetRetrievedAt().AsTime()
			m.Origin.RetrievedAt = &t
		}
	}
	if m.IsZero() {
		return nil
	}
	return m
}

// metadataToProto converts the metadata of an upload, one entry for each
// attestation; an attestation with none gets an empty one, so the list
// stays in step.
func metadataToProto(metadata []*Metadata) []*stashv1.Metadata {
	if len(metadata) == 0 {
		return nil
	}
	out := make([]*stashv1.Metadata, len(metadata))
	for i, m := range metadata {
		out[i] = &stashv1.Metadata{}
		if m.IsZero() {
			continue
		}
		out[i].Annotations = m.Annotations
		if !m.Origin.isZero() {
			out[i].Origin = &stashv1.Origin{Type: m.Origin.Type, Uri: m.Origin.URI}
			if m.Origin.RetrievedAt != nil {
				out[i].Origin.RetrievedAt = timestamppb.New(*m.Origin.RetrievedAt)
			}
		}
	}
	return out
}

// protoToPolicy converts a proto Policy to a client Policy.
func protoToPolicy(pb *stashv1.Policy) *Policy {
	if pb == nil {
		return nil
	}

	p := &Policy{
		LineageID:        pb.GetLineageId(),
		Version:          pb.GetVersion(),
		DocumentKind:     pb.GetDocumentKind(),
		ContentHash:      pb.GetContentHash(),
		PredicateType:    pb.GetPredicateType(),
		Signed:           pb.GetSigned(),
		Validated:        pb.GetValidated(),
		ValidationError:  pb.GetValidationError(),
		SignerIdentities: pb.GetSignerIdentities(),
	}

	if pb.GetCreatedAt() != nil {
		p.CreatedAt = pb.GetCreatedAt().AsTime()
	}

	return p
}

// protoToPolicyResult converts a proto PolicyResult to a client PolicyResult.
func protoToPolicyResult(pb *stashv1.PolicyResult) *PolicyResult {
	if pb == nil {
		return nil
	}

	return &PolicyResult{
		LineageID:        pb.GetLineageId(),
		Version:          pb.GetVersion(),
		DocumentKind:     pb.GetDocumentKind(),
		ContentHash:      pb.GetContentHash(),
		Signed:           pb.GetSigned(),
		Validated:        pb.GetValidated(),
		SignerIdentities: pb.GetSignerIdentities(),
		Existed:          pb.GetExisted(),
		Error:            pb.GetError(),
	}
}

// parseAddress extracts host:port and determines if insecure from a URL.
func parseAddress(baseURL string) (address string, insecure bool) {
	// Parse the URL
	u, err := url.Parse(baseURL)
	if err != nil {
		// Assume it's already in host:port format
		return baseURL, true
	}

	// Determine if insecure based on scheme
	insecure = u.Scheme == "http"

	// Extract host:port
	host := u.Hostname()
	port := u.Port()

	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}

	return host + ":" + port, insecure
}

// protoToNamespace converts a proto Namespace to the client model. The
// numeric id is a storage detail the proto does not carry.
func protoToNamespace(pb *stashv1.Namespace) *Namespace {
	if pb == nil {
		return nil
	}
	ns := &Namespace{
		OrgID:            pb.GetOrgId(),
		Name:             pb.GetName(),
		Public:           pb.GetPublic(),
		AttestationCount: pb.AttestationCount,
		PolicyCount:      pb.PolicyCount,
	}
	if ts := pb.GetCreatedAt(); ts != nil {
		ns.CreatedAt = ts.AsTime()
	}
	if ts := pb.GetUpdatedAt(); ts != nil {
		ns.UpdatedAt = ts.AsTime()
	}
	return ns
}

// annotationString is an annotation's value as text. The server wraps a
// string in a StringValue, and that is what it is unwrapped from: the
// bytes of the Any are the wrapper's encoding, not the string. A value of
// another kind reads as its JSON, and one that cannot be read as the
// bytes it came in.
func annotationString(v *anypb.Any) string {
	msg, err := v.UnmarshalNew()
	if err != nil {
		return string(v.GetValue())
	}
	switch m := msg.(type) {
	case *wrapperspb.StringValue:
		return m.GetValue()
	case *structpb.Value:
		if s, ok := m.GetKind().(*structpb.Value_StringValue); ok {
			return s.StringValue
		}
	}
	data, err := protojson.Marshal(msg)
	if err != nil {
		return string(v.GetValue())
	}
	return string(data)
}
