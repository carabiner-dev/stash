package client

import (
	"testing"

	"github.com/carabiner-dev/stash/pkg/client/config"
)

func TestNormalizeNamespace(t *testing.T) {
	tests := []struct {
		name      string
		namespace string
		want      string
	}{
		{
			name:      "empty namespace stays empty",
			namespace: "",
			want:      "",
		},
		{
			name:      "named namespace stays as-is",
			namespace: "production",
			want:      "production",
		},
		{
			name:      "underscore stays as underscore",
			namespace: "_",
			want:      "_",
		},
		{
			name:      "wildcard stays as wildcard",
			namespace: "*",
			want:      "*",
		},
		{
			name:      "app namespace",
			namespace: "app",
			want:      "app",
		},
		{
			name:      "a repository's namespace travels as one segment",
			namespace: "repository:acme/github/acme-gh/widgets",
			want:      "repository:acme%2Fgithub%2Facme-gh%2Fwidgets",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := normalizeNamespace(tt.namespace)
			if got != tt.want {
				t.Errorf("normalizeNamespace(%q) = %q, want %q", tt.namespace, got, tt.want)
			}
		})
	}
}

// A name that is a dot segment would address another resource once the
// path is joined: the request is refused, not rewritten.
func TestRequestURLRefusesDotSegments(t *testing.T) {
	c := &Client{config: &config.Config{BaseURL: "https://stash.example.test"}}

	got, err := c.requestURL("/v1/attestations/acme/project:widgets/att-1")
	if err != nil || got != "https://stash.example.test/v1/attestations/acme/project:widgets/att-1" {
		t.Errorf("requestURL = %q, %v", got, err)
	}
	// A dot inside a name is a name.
	if _, err := c.requestURL("/v1/attestations/acme/v1.2/..att"); err != nil {
		t.Errorf("a name with dots was refused: %v", err)
	}
	for _, path := range []string{
		"/v1/attestations/acme/../other",
		"/v1/attestations/acme/_/..",
		"/v1/attestations/./acme",
	} {
		if got, err := c.requestURL(path); err == nil {
			t.Errorf("requestURL(%q) = %q, want it refused", path, got)
		}
	}
}
