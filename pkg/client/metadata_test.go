package client

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	stashv1 "github.com/carabiner-dev/stash/api/carabiner/stash/v1"
)

const (
	originRelease = "release"
	eventID       = "evt-1"
	eventKey      = "event"
)

var retrieved = time.Date(2026, 12, 17, 8, 0, 0, 0, time.UTC)

func mirrored() *Metadata {
	return &Metadata{
		Origin:      &Origin{Type: originRelease, URI: "https://example.com/acme/widgets/releases/v1/provenance.intoto.jsonl", RetrievedAt: &retrieved},
		Annotations: map[string]string{eventKey: eventID},
	}
}

// The metadata travels beside its attestation, in the same order, and an
// attestation with none holds its place with an empty entry.
func TestGRPCUploadWithMetadata(t *testing.T) {
	c, capture := newBufconnClient(t)
	capture.uploadResp = &stashv1.UploadAttestationsResponse{
		Results: []*stashv1.AttestationResult{{AttestationId: "a"}, {AttestationId: "b"}},
	}
	atts := [][]byte{[]byte("{}"), []byte("{}")}

	if _, err := c.UploadAttestationsWithMetadata(context.Background(), testOrgID, "", atts, []*Metadata{nil, mirrored()}); err != nil {
		t.Fatalf("UploadAttestationsWithMetadata: %v", err)
	}
	sent := capture.uploadReq.GetMetadata()
	if len(sent) != 2 {
		t.Fatalf("metadata sent: got %d entries, want 2", len(sent))
	}
	if sent[0].GetOrigin() != nil || len(sent[0].GetAnnotations()) != 0 {
		t.Errorf("first attestation has none, sent %v", sent[0])
	}
	o := sent[1].GetOrigin()
	if o.GetType() != originRelease || !strings.HasSuffix(o.GetUri(), "provenance.intoto.jsonl") || !o.GetRetrievedAt().AsTime().Equal(retrieved) {
		t.Errorf("origin sent: %v", o)
	}
	if sent[1].GetAnnotations()[eventKey] != eventID {
		t.Errorf("annotations sent: %v", sent[1].GetAnnotations())
	}

	// A plain upload sends none.
	if _, err := c.UploadAttestations(context.Background(), testOrgID, "", atts); err != nil {
		t.Fatalf("UploadAttestations: %v", err)
	}
	if got := capture.uploadReq.GetMetadata(); len(got) != 0 {
		t.Errorf("plain upload sent metadata: %v", got)
	}

	// A list that does not pair with the attestations is refused unsent.
	capture.uploadReq = nil
	if _, err := c.UploadAttestationsWithMetadata(context.Background(), testOrgID, "", atts, []*Metadata{mirrored()}); err == nil {
		t.Error("one entry for two attestations was accepted")
	}
	if capture.uploadReq != nil {
		t.Error("the mismatched upload was sent")
	}
}

func TestRESTUploadWithMetadata(t *testing.T) {
	var body struct {
		Attestations []json.RawMessage `json:"attestations"`
		Metadata     []*Metadata       `json:"metadata"`
	}
	var raw string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body) //nolint:errcheck // test server
		raw = string(data)
		_ = json.Unmarshal(data, &body)                                                       //nolint:errcheck // asserted below
		_, _ = w.Write([]byte(`{"results":[{"attestation_id":"a"},{"attestation_id":"b"}]}`)) //nolint:errcheck // test server
	}))
	defer srv.Close()
	c := NewClient(srv.URL, "token")
	atts := [][]byte{[]byte("{}"), []byte("{}")}

	if _, err := c.UploadAttestationsWithMetadata(context.Background(), testOrgID, "ns", atts, []*Metadata{mirrored(), nil}); err != nil {
		t.Fatalf("UploadAttestationsWithMetadata: %v", err)
	}
	if len(body.Metadata) != 2 || body.Metadata[1] == nil {
		t.Fatalf("metadata sent: %s", raw)
	}
	if o := body.Metadata[0].Origin; o == nil || o.Type != originRelease || o.RetrievedAt == nil || !o.RetrievedAt.Equal(retrieved) {
		t.Errorf("origin sent: %s", raw)
	}
	if !body.Metadata[1].IsZero() {
		t.Errorf("second attestation has none, sent: %s", raw)
	}

	if _, err := c.UploadAttestations(context.Background(), testOrgID, "ns", atts); err != nil {
		t.Fatalf("UploadAttestations: %v", err)
	}
	if strings.Contains(raw, "metadata") {
		t.Errorf("plain upload sent metadata: %s", raw)
	}

	if _, err := c.UploadAttestationsWithMetadata(context.Background(), testOrgID, "ns", atts, []*Metadata{nil, nil, nil}); err == nil {
		t.Error("three entries for two attestations were accepted")
	}
}

// What the store keeps beside an attestation reaches the reader, and an
// attestation with none has none.
func TestProtoToAttestationMetadata(t *testing.T) {
	att := protoToAttestation(&stashv1.Attestation{
		AttestationId: "a",
		Metadata: &stashv1.Metadata{
			Origin:      &stashv1.Origin{Type: "note", Uri: "git+https://example.com/acme/widgets@abc", RetrievedAt: timestamppb.New(retrieved)},
			Annotations: map[string]string{eventKey: eventID},
		},
	})
	m := att.Metadata
	if m == nil || m.Origin == nil || m.Origin.Type != "note" || m.Origin.RetrievedAt == nil || !m.Origin.RetrievedAt.Equal(retrieved) || m.Annotations[eventKey] != eventID {
		t.Errorf("metadata read: %+v", m)
	}
	if got := protoToAttestation(&stashv1.Attestation{AttestationId: "b"}).Metadata; got != nil {
		t.Errorf("attestation without metadata read %+v", got)
	}
	if got := protoToAttestation(&stashv1.Attestation{AttestationId: "c", Metadata: &stashv1.Metadata{}}).Metadata; got != nil {
		t.Errorf("empty metadata read %+v", got)
	}
}
