package conformance

import (
	"errors"
	"io"
	"testing"

	"github.com/adilalperenciftci/pqdown/internal/handshake"
)

func TestClassifyMalformedShare(t *testing.T) {
	cases := []struct {
		name   string
		result handshake.Result
		err    error
		want   string
	}{
		{"early alert", handshake.Result{}, handshake.AlertError{Level: 2, Description: 47}, "pass"},
		{"early close", handshake.Result{}, io.EOF, "pass"},
		{"encrypted flight", handshake.Result{EncryptedFlightObserved: true}, errors.New("record authentication failed"), "fail"},
		{"no proof after ServerHello", handshake.Result{Events: []handshake.Event{{Direction: "received", Type: 2}}}, io.EOF, "inconclusive"},
		{"timeout", handshake.Result{}, errors.New("i/o timeout"), "inconclusive"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := classify(tc.result, tc.err); got != tc.want {
				t.Fatalf("got=%s want=%s", got, tc.want)
			}
		})
	}
}
