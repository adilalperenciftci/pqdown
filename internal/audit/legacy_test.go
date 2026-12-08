package audit

import (
	"errors"
	"testing"
)

func TestLegacyVersionErrorSource(t *testing.T) {
	for _, tc := range []struct{ message, want string }{
		{"remote error: tls: protocol version not supported", "rejected"},
		{"remote error: tls: handshake failure", "rejected"},
		{"tls: protocol version not supported", "undecidable"},
		{"tls: handshake failure", "undecidable"},
	} {
		if got := classifyLegacyError(errors.New(tc.message)); got != tc.want {
			t.Errorf("%q: got %s, want %s", tc.message, got, tc.want)
		}
	}
}
