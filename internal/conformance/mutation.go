package conformance

import (
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/adilalperenciftci/pqdown/internal/groups"
	"github.com/adilalperenciftci/pqdown/internal/wire"
)

type layout struct{ kemOffset, kemBytes, classicalOffset, classicalBytes int }

func shareLayout(group uint16) (layout, error) {
	switch group {
	case groups.X25519MLKEM768:
		return layout{0, 1184, 1184, 32}, nil
	case groups.SecP256r1MLKEM768:
		return layout{65, 1184, 0, 65}, nil
	case groups.SecP384r1MLKEM1024:
		return layout{97, 1568, 0, 97}, nil
	case groups.MLKEM768:
		return layout{0, 1184, 0, 0}, nil
	case groups.MLKEM1024:
		return layout{0, 1568, 0, 0}, nil
	default:
		return layout{}, fmt.Errorf("group %s has no supported conformance layout", groups.Name(group))
	}
}

func mutateShare(h *wire.ClientHello, group uint16, check string, variant any) error {
	shape, err := shareLayout(group)
	if err != nil {
		return err
	}
	for i := range h.Extensions {
		if h.Extensions[i].Type != 51 {
			continue
		}
		data := h.Extensions[i].Data
		if len(data) < 6 || int(binary.BigEndian.Uint16(data[:2])) != len(data)-2 || binary.BigEndian.Uint16(data[2:4]) != group || int(binary.BigEndian.Uint16(data[4:6])) != len(data)-6 {
			return errors.New("expected one matching key share")
		}
		share := append([]byte(nil), data[6:]...)
		if len(share) != shape.kemBytes+shape.classicalBytes {
			return errors.New("unexpected key share length")
		}
		switch check {
		case "C1":
			coefficient, ok := variant.(int)
			if !ok || coefficient < 0 || coefficient >= (shape.kemBytes-32)*2/3 {
				return errors.New("invalid coefficient index")
			}
			pos := shape.kemOffset + 3*(coefficient/2)
			if coefficient%2 == 0 {
				share[pos] = 0x01
				share[pos+1] = (share[pos+1] & 0xf0) | 0x0d
			} else {
				share[pos+1] = (share[pos+1] & 0x0f) | 0x10
				share[pos+2] = 0xd0
			}
		case "C2":
			if variant == "short" {
				share = share[:len(share)-1]
			} else if variant == "long" {
				share = append(share, 0)
			} else {
				return errors.New("unknown length variant")
			}
		case "C3":
			if group != groups.X25519MLKEM768 || variant != "zero" {
				return errors.New("C3 requires X25519MLKEM768 zero")
			}
			clear(share[shape.classicalOffset : shape.classicalOffset+shape.classicalBytes])
		case "C4":
			if shape.classicalBytes != 65 && shape.classicalBytes != 97 {
				return errors.New("C4 requires a NIST-curve hybrid")
			}
			clear(share[:shape.classicalBytes])
			if variant == "off_curve" {
				share[0] = 4
			} else if variant != "infinity" {
				return errors.New("unknown curve variant")
			}
		default:
			return fmt.Errorf("unknown conformance check %s", check)
		}
		changed := make([]byte, 6+len(share))
		binary.BigEndian.PutUint16(changed[:2], uint16(4+len(share)))
		binary.BigEndian.PutUint16(changed[2:4], group)
		binary.BigEndian.PutUint16(changed[4:6], uint16(len(share)))
		copy(changed[6:], share)
		h.Extensions[i].Data = changed
		return nil
	}
	return errors.New("key_share extension missing")
}

func mutateOfferRule(h *wire.ClientHello, group uint16, check string) error {
	switch check {
	case "C5":
		for i := range h.Extensions {
			if h.Extensions[i].Type == 10 {
				h.Extensions[i].Data = []byte{0, 2, 0, byte(groups.X25519)}
				return nil
			}
		}
		return errors.New("supported_groups extension missing")
	case "C6":
		for i := range h.Extensions {
			if h.Extensions[i].Type != 51 {
				continue
			}
			original := h.Extensions[i].Data
			if len(original) < 6 || binary.BigEndian.Uint16(original[2:4]) != group || int(binary.BigEndian.Uint16(original[:2])) != len(original)-2 {
				return errors.New("expected one key share")
			}
			entry := original[2:]
			duplicate := make([]byte, 2+2*len(entry))
			binary.BigEndian.PutUint16(duplicate[:2], uint16(2*len(entry)))
			copy(duplicate[2:], entry)
			copy(duplicate[2+len(entry):], entry)
			h.Extensions[i].Data = duplicate
			return nil
		}
		return errors.New("key_share extension missing")
	default:
		return fmt.Errorf("unknown offer rule %s", check)
	}
}
