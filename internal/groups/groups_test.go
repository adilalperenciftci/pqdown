package groups

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"testing"
)

func TestSharesComplete(t *testing.T) {
	for _, tc := range []struct {
		id                              uint16
		clientLen, serverLen, secretLen int
	}{
		{X25519, 32, 32, 32},
		{SecP256r1, 65, 65, 32},
		{SecP384r1, 97, 97, 48},
		{MLKEM768, 1184, 1088, 32},
		{MLKEM1024, 1568, 1568, 32},
		{SecP256r1MLKEM768, 1249, 1153, 64},
		{X25519MLKEM768, 1216, 1120, 64},
		{SecP384r1MLKEM1024, 1665, 1665, 80},
	} {
		t.Run(Name(tc.id), func(t *testing.T) {
			client, err := Generate(tc.id)
			if err != nil {
				t.Fatal(err)
			}
			if len(client.Public) != tc.clientLen {
				t.Fatalf("client share = %d", len(client.Public))
			}
			serverShare, serverSecret, err := fixtureServerShare(tc.id, client.Public)
			if err != nil {
				t.Fatal(err)
			}
			if len(serverShare) != tc.serverLen {
				t.Fatalf("server share = %d", len(serverShare))
			}
			got, err := client.Shared(serverShare)
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != tc.secretLen || !bytes.Equal(got, serverSecret) {
				t.Fatal("shared secret mismatch")
			}
			if _, err := client.Shared(serverShare[:len(serverShare)-1]); err == nil {
				t.Fatal("accepted short server share")
			}
		})
	}
}

func fixtureServerShare(id uint16, client []byte) ([]byte, []byte, error) {
	var curve ecdh.Curve
	var kemSize int
	var kemFirst bool
	switch id {
	case X25519:
		curve = ecdh.X25519()
	case SecP256r1:
		curve = ecdh.P256()
	case SecP384r1:
		curve = ecdh.P384()
	case MLKEM768:
		kemSize = mlkem.EncapsulationKeySize768
	case MLKEM1024:
		kemSize = mlkem.EncapsulationKeySize1024
	case X25519MLKEM768:
		curve, kemSize, kemFirst = ecdh.X25519(), mlkem.EncapsulationKeySize768, true
	case SecP256r1MLKEM768:
		curve, kemSize = ecdh.P256(), mlkem.EncapsulationKeySize768
	case SecP384r1MLKEM1024:
		curve, kemSize = ecdh.P384(), mlkem.EncapsulationKeySize1024
	}
	var ecdhClient, kemClient []byte
	if curve == nil {
		kemClient = client
	} else if kemSize == 0 {
		ecdhClient = client
	} else if kemFirst {
		kemClient, ecdhClient = client[:kemSize], client[kemSize:]
	} else {
		ecdhClient, kemClient = client[:len(client)-kemSize], client[len(client)-kemSize:]
	}
	var ecdhShare, ecdhSecret, ct, kemSecret []byte
	if curve != nil {
		serverKey, err := curve.GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		peer, err := curve.NewPublicKey(ecdhClient)
		if err != nil {
			return nil, nil, err
		}
		ecdhSecret, err = serverKey.ECDH(peer)
		if err != nil {
			return nil, nil, err
		}
		ecdhShare = serverKey.PublicKey().Bytes()
	}
	if kemSize == mlkem.EncapsulationKeySize768 {
		key, err := mlkem.NewEncapsulationKey768(kemClient)
		if err != nil {
			return nil, nil, err
		}
		kemSecret, ct = key.Encapsulate()
	} else if kemSize == mlkem.EncapsulationKeySize1024 {
		key, err := mlkem.NewEncapsulationKey1024(kemClient)
		if err != nil {
			return nil, nil, err
		}
		kemSecret, ct = key.Encapsulate()
	}
	if kemFirst || curve == nil {
		return append(ct, ecdhShare...), append(kemSecret, ecdhSecret...), nil
	}
	return append(ecdhShare, ct...), append(ecdhSecret, kemSecret...), nil
}
