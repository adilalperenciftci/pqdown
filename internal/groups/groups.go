package groups

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"errors"
	"fmt"
)

const (
	SecP256r1          uint16 = 0x0017
	SecP384r1          uint16 = 0x0018
	X25519             uint16 = 0x001d
	MLKEM768           uint16 = 0x0201
	MLKEM1024          uint16 = 0x0202
	SecP256r1MLKEM768  uint16 = 0x11eb
	X25519MLKEM768     uint16 = 0x11ec
	SecP384r1MLKEM1024 uint16 = 0x11ed
)

var All = []uint16{X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM768, MLKEM1024, X25519, SecP256r1, SecP384r1}

func Name(id uint16) string {
	switch id {
	case X25519:
		return "x25519"
	case SecP256r1:
		return "secp256r1"
	case SecP384r1:
		return "secp384r1"
	case MLKEM768:
		return "MLKEM768"
	case MLKEM1024:
		return "MLKEM1024"
	case X25519MLKEM768:
		return "X25519MLKEM768"
	case SecP256r1MLKEM768:
		return "SecP256r1MLKEM768"
	case SecP384r1MLKEM1024:
		return "SecP384r1MLKEM1024"
	default:
		return fmt.Sprintf("0x%04x", id)
	}
}

func IsPQ(id uint16) bool {
	switch id {
	case MLKEM768, MLKEM1024, X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024:
		return true
	default:
		return false
	}
}

type Share struct {
	Group   uint16
	Public  []byte
	ecdhKey *ecdh.PrivateKey
	kem768  *mlkem.DecapsulationKey768
	kem1024 *mlkem.DecapsulationKey1024
}

func Generate(id uint16) (*Share, error) {
	s := &Share{Group: id}
	var curve ecdh.Curve
	var kemBits int
	var kemFirst bool
	switch id {
	case X25519:
		curve = ecdh.X25519()
	case SecP256r1:
		curve = ecdh.P256()
	case SecP384r1:
		curve = ecdh.P384()
	case MLKEM768:
		kemBits = 768
	case MLKEM1024:
		kemBits = 1024
	case X25519MLKEM768:
		curve, kemBits, kemFirst = ecdh.X25519(), 768, true
	case SecP256r1MLKEM768:
		curve, kemBits = ecdh.P256(), 768
	case SecP384r1MLKEM1024:
		curve, kemBits = ecdh.P384(), 1024
	default:
		return nil, fmt.Errorf("unsupported group %s", Name(id))
	}
	var ec, kem []byte
	if curve != nil {
		key, err := curve.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		s.ecdhKey = key
		ec = key.PublicKey().Bytes()
	}
	switch kemBits {
	case 768:
		key, err := mlkem.GenerateKey768()
		if err != nil {
			return nil, err
		}
		s.kem768 = key
		kem = key.EncapsulationKey().Bytes()
	case 1024:
		key, err := mlkem.GenerateKey1024()
		if err != nil {
			return nil, err
		}
		s.kem1024 = key
		kem = key.EncapsulationKey().Bytes()
	}
	if kemFirst || curve == nil {
		s.Public = append(kem, ec...)
	} else {
		s.Public = append(ec, kem...)
	}
	return s, nil
}

func (s *Share) Shared(server []byte) ([]byte, error) {
	var ecSize, kemSize int
	switch s.Group {
	case X25519:
		ecSize = 32
	case SecP256r1:
		ecSize = 65
	case SecP384r1:
		ecSize = 97
	case MLKEM768:
		kemSize = mlkem.CiphertextSize768
	case MLKEM1024:
		kemSize = mlkem.CiphertextSize1024
	case X25519MLKEM768:
		ecSize, kemSize = 32, mlkem.CiphertextSize768
	case SecP256r1MLKEM768:
		ecSize, kemSize = 65, mlkem.CiphertextSize768
	case SecP384r1MLKEM1024:
		ecSize, kemSize = 97, mlkem.CiphertextSize1024
	default:
		return nil, errors.New("unsupported key share group")
	}
	if len(server) != ecSize+kemSize {
		return nil, fmt.Errorf("server share length %d; want %d", len(server), ecSize+kemSize)
	}
	var ecPart, kemPart []byte
	if ecSize == 0 {
		kemPart = server
	} else if kemSize == 0 {
		ecPart = server
	} else if s.Group == X25519MLKEM768 {
		kemPart, ecPart = server[:kemSize], server[kemSize:]
	} else {
		ecPart, kemPart = server[:ecSize], server[ecSize:]
	}
	var ecSecret, kemSecret []byte
	if ecSize > 0 {
		peer, err := s.ecdhKey.Curve().NewPublicKey(ecPart)
		if err != nil {
			return nil, fmt.Errorf("invalid ECDHE share: %w", err)
		}
		ecSecret, err = s.ecdhKey.ECDH(peer)
		if err != nil {
			return nil, fmt.Errorf("ECDHE calculation: %w", err)
		}
	}
	if kemSize > 0 {
		var err error
		if s.kem768 != nil {
			kemSecret, err = s.kem768.Decapsulate(kemPart)
		} else {
			kemSecret, err = s.kem1024.Decapsulate(kemPart)
		}
		if err != nil {
			return nil, fmt.Errorf("ML-KEM decapsulation: %w", err)
		}
	}
	if s.Group == X25519MLKEM768 || ecSize == 0 {
		return append(kemSecret, ecSecret...), nil
	}
	return append(ecSecret, kemSecret...), nil
}
