package conformance

import (
	"encoding/binary"
	"testing"

	"github.com/adilalperenciftci/pqdown/internal/groups"
	"github.com/adilalperenciftci/pqdown/internal/wire"
)

func helloWithShare(group uint16, share []byte) wire.ClientHello {
	data := make([]byte, 6+len(share))
	binary.BigEndian.PutUint16(data[:2], uint16(4+len(share)))
	binary.BigEndian.PutUint16(data[2:4], group)
	binary.BigEndian.PutUint16(data[4:6], uint16(len(share)))
	copy(data[6:], share)
	return wire.ClientHello{Extensions: []wire.Extension{{Type: 51, Data: data}}}
}

func TestMutateEncapsulationKeyCoefficient(t *testing.T) {
	h := helloWithShare(groups.X25519MLKEM768, make([]byte, 1184+32))
	if err := mutateShare(&h, groups.X25519MLKEM768, "C1", 767); err != nil {
		t.Fatal(err)
	}
	got := h.Extensions[0].Data
	if len(got) != 6+1184+32 || binary.BigEndian.Uint16(got[:2]) != uint16(len(got)-2) {
		t.Fatalf("length=%d", len(got))
	}
	// Coefficient 767 is the high 12 bits of the last packed pair.
	offset := 6 + 3*(767/2) + 1
	if got[offset]>>4 != 1 || got[offset+1] != 0xD0 {
		t.Fatalf("encoded coefficient = %x", got[offset:offset+2])
	}
}

func TestMutateShareLength(t *testing.T) {
	for _, tc := range []struct {
		variant string
		delta   int
	}{{"short", -1}, {"long", 1}} {
		h := helloWithShare(groups.X25519MLKEM768, make([]byte, 1184+32))
		if err := mutateShare(&h, groups.X25519MLKEM768, "C2", tc.variant); err != nil {
			t.Fatal(err)
		}
		data := h.Extensions[0].Data
		if len(data) != 6+1184+32+tc.delta || int(binary.BigEndian.Uint16(data[4:6])) != 1184+32+tc.delta {
			t.Fatalf("%s length=%d", tc.variant, len(data))
		}
	}
}

func TestZeroClassicalHalfPreservesKEM(t *testing.T) {
	share := make([]byte, 1184+32)
	for i := range share {
		share[i] = 0x5a
	}
	h := helloWithShare(groups.X25519MLKEM768, share)
	if err := mutateShare(&h, groups.X25519MLKEM768, "C3", "zero"); err != nil {
		t.Fatal(err)
	}
	got := h.Extensions[0].Data[6:]
	for i := 0; i < 1184; i++ {
		if got[i] != 0x5a {
			t.Fatal("KEM half changed")
		}
	}
	for _, b := range got[1184:] {
		if b != 0 {
			t.Fatal("classical half not zero")
		}
	}
}

func TestMutateOfferRules(t *testing.T) {
	for _, check := range []string{"C5", "C6"} {
		h := helloWithShare(groups.X25519MLKEM768, make([]byte, 1184+32))
		h.Extensions = append([]wire.Extension{{Type: 10, Data: []byte{0, 2, 0x11, 0xec}}}, h.Extensions...)
		if err := mutateOfferRule(&h, groups.X25519MLKEM768, check); err != nil {
			t.Fatal(err)
		}
		if check == "C5" {
			if got := h.Extensions[0].Data; len(got) != 4 || binary.BigEndian.Uint16(got[2:]) != groups.X25519 {
				t.Fatalf("supported groups = %x", got)
			}
		} else {
			data := h.Extensions[1].Data
			if len(data) != 2+2*(4+1184+32) || int(binary.BigEndian.Uint16(data[:2])) != len(data)-2 {
				t.Fatalf("duplicate shares length=%d", len(data))
			}
		}
	}
}
