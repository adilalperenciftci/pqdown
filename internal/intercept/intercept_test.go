package intercept

import (
	"bytes"
	"testing"

	"github.com/adilalperenciftci/pqdown/internal/groups"
	"github.com/adilalperenciftci/pqdown/internal/wire"
)

func TestStripPQRemovesOnlyPQGroupsAndShares(t *testing.T) {
	pq := bytes.Repeat([]byte{1}, 1216)
	classical := bytes.Repeat([]byte{2}, 32)
	groupsData, _ := wire.Vec16(nil, wire.Put16(wire.Put16(nil, groups.X25519MLKEM768), groups.X25519))
	shares := wire.Put16(nil, groups.X25519MLKEM768)
	shares, _ = wire.Vec16(shares, pq)
	shares = wire.Put16(shares, groups.X25519)
	shares, _ = wire.Vec16(shares, classical)
	sharesData, _ := wire.Vec16(nil, shares)
	h := wire.ClientHello{LegacyVersion: 0x0303, CipherSuites: []uint16{0x1301}, Extensions: []wire.Extension{{Type: 10, Data: groupsData}, {Type: 51, Data: sharesData}}}
	body, _ := wire.MarshalClientHello(h)
	raw, _ := wire.MarshalHandshake(1, body)
	edited, err := StripPQClientHello(raw)
	if err != nil {
		t.Fatal(err)
	}
	_, editedBody, rest, err := wire.SplitHandshake(edited)
	if err != nil || len(rest) != 0 {
		t.Fatal(err)
	}
	parsed, err := wire.ParseClientHello(editedBody)
	if err != nil {
		t.Fatal(err)
	}
	g, _ := wire.FindExtension(parsed.Extensions, 10)
	if !bytes.Equal(g, []byte{0, 2, 0, 29}) {
		t.Fatalf("groups=%x", g)
	}
	k, _ := wire.FindExtension(parsed.Extensions, 51)
	if !bytes.Equal(k[:6], []byte{0, 36, 0, 29, 0, 32}) {
		t.Fatalf("keyshare header=%x", k[:6])
	}
	if !bytes.Equal(k[6:], classical) {
		t.Fatal("classical keyshare changed")
	}
}

func TestRewriteServerGroup(t *testing.T) {
	h := wire.ServerHello{LegacyVersion: 0x0303, CipherSuite: 0x1301, Extensions: []wire.Extension{{Type: 43, Data: []byte{3, 4}}, {Type: 51, Data: []byte{0, 29, 0, 1, 7}}}}
	body, _ := wire.MarshalServerHello(h)
	raw, _ := wire.MarshalHandshake(2, body)
	changed, err := RewriteServerGroup(raw, groups.MLKEM1024)
	if err != nil {
		t.Fatal(err)
	}
	_, body, _, err = wire.SplitHandshake(changed)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := wire.ParseServerHello(body)
	if err != nil {
		t.Fatal(err)
	}
	share, _ := wire.FindExtension(parsed.Extensions, 51)
	if !bytes.Equal(share, []byte{2, 2, 0, 1, 7}) {
		t.Fatalf("share=%x", share)
	}
}
