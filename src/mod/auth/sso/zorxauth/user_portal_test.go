package zorxauth

import (
	"encoding/json"
	"testing"
)

func TestFullNameFromOIDCClaims(t *testing.T) {
	tests := []struct {
		name   string
		claims map[string]json.RawMessage
		want   string
	}{
		{
			name: "name claim",
			claims: map[string]json.RawMessage{
				"name": json.RawMessage(`"Jimmy Galland"`),
			},
			want: "Jimmy Galland",
		},
		{
			name: "trims surrounding whitespace",
			claims: map[string]json.RawMessage{
				"name": json.RawMessage(`"  Jimmy Galland  "`),
			},
			want: "Jimmy Galland",
		},
		{
			name:   "missing name claim",
			claims: map[string]json.RawMessage{},
			want:   "",
		},
		{
			name: "non-string name claim",
			claims: map[string]json.RawMessage{
				"name": json.RawMessage(`123`),
			},
			want: "",
		},
		{
			name: "invalid name claim",
			claims: map[string]json.RawMessage{
				"name": json.RawMessage(`not-json`),
			},
			want: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := fullNameFromOIDCClaims(tt.claims); got != tt.want {
				t.Fatalf("fullNameFromOIDCClaims() = %q, want %q", got, tt.want)
			}
		})
	}
}
