package kem

import (
	"crypto/mlkem"
	"encoding/asn1"
	"encoding/pem"
	"fmt"

	pqcwrap "github.com/salrashid123/go-pqc-wrapping"
)

type MLKEM struct {
	pqcwrap.KEM
	subjectPublicKeyInfo *pqcwrap.SubjectPublicKeyInfo
	privateKeyInfo       *pqcwrap.PrivateKeyInfo
}

func NewKEM(publicKey []byte, privateKey []byte) (*MLKEM, error) {
	var pukix pqcwrap.SubjectPublicKeyInfo
	var prkix pqcwrap.PrivateKeyInfo
	if privateKey != nil {
		prPEMblock, rest := pem.Decode(privateKey)
		if len(rest) != 0 {
			return nil, fmt.Errorf("go-pqc-wrapping: error getting private PEM")
		}
		if rest, err := asn1.Unmarshal(prPEMblock.Bytes, &prkix); err != nil {
			return nil, fmt.Errorf("go-pqc-wrapping: failed to unmarshal private key")
		} else if len(rest) != 0 {
			return nil, fmt.Errorf("go-pqc-wrapping: failed to decode private key PEM rest")
		}
		if prkix.PrivateKeyAlgorithm.Algorithm.Equal(pqcwrap.MLKEM768_OID) {
			mk, err := mlkem.NewDecapsulationKey768(prkix.PrivateKey)
			if err != nil {
				return nil, fmt.Errorf("go-pqc-wrapping: error getting public from private %v", err)
			}
			mldsaPubKey := mk.EncapsulationKey().Bytes()

			pukix = pqcwrap.SubjectPublicKeyInfo{
				Algorithm: prkix.PrivateKeyAlgorithm,
				PublicKey: asn1.BitString{
					Bytes:     mldsaPubKey,
					BitLength: len(mldsaPubKey) * 8,
				},
			}
		}
	} else if publicKey != nil {
		pubPEMblock, rest := pem.Decode(publicKey)
		if len(rest) != 0 {
			return nil, fmt.Errorf("go-pqc-wrapping: error decoding provided as PEM")
		}
		if rest, err := asn1.Unmarshal(pubPEMblock.Bytes, &pukix); err != nil {
			return nil, fmt.Errorf("go-pqc-wrapping: error unmarshaling public PEM to asn1: %w", err)
		} else if len(rest) != 0 {
			return nil, fmt.Errorf("go-pqc-wrapping: error unmarshaling publicKey PEM; rest not null")
		}

	} else {
		return nil, fmt.Errorf("go-pqc-wrapping: both public and private key cannot be nil")
	}
	return &MLKEM{
		subjectPublicKeyInfo: &pukix,
		privateKeyInfo:       &prkix,
	}, nil
}

func (k *MLKEM) GetOID() asn1.ObjectIdentifier {
	return k.subjectPublicKeyInfo.Algorithm.Algorithm
}
func (k *MLKEM) GetSubjectPublicKeyInfo() *pqcwrap.SubjectPublicKeyInfo {
	return k.subjectPublicKeyInfo
}
func (k *MLKEM) GetPrivateKeyInfo() (*pqcwrap.PrivateKeyInfo, error) {
	return k.privateKeyInfo, nil
}

func (k *MLKEM) Encapsulate() (sharedKey []byte, ciphertext []byte, err error) {

	var kemCipherText []byte
	var kemSharedSecret []byte

	// initialize an encapsulation key based on the type
	// then acquire the kem ciphertext and the sharedkey
	switch k.subjectPublicKeyInfo.Algorithm.Algorithm.String() {
	case pqcwrap.MLKEM768_OID.String():
		ek, err := mlkem.NewEncapsulationKey768(k.subjectPublicKeyInfo.PublicKey.Bytes)
		if err != nil {
			return nil, nil, fmt.Errorf("go-pqc-wrapping: error creating encapsulation key %v", err)
		}
		kemSharedSecret, kemCipherText = ek.Encapsulate()
	case pqcwrap.MLKEM1024_OID.String():
		ek, err := mlkem.NewEncapsulationKey1024(k.subjectPublicKeyInfo.PublicKey.Bytes)
		if err != nil {
			return nil, nil, fmt.Errorf("go-pqc-wrapping: error creating encapsulation key %v", err)
		}
		kemSharedSecret, kemCipherText = ek.Encapsulate()
	default:
		return nil, nil, fmt.Errorf("go-pqc-wrapping: error unsupported algorithm %s", k.subjectPublicKeyInfo.Algorithm.Algorithm.String())
	}
	return kemSharedSecret, kemCipherText, nil
}

func (k *MLKEM) Decapsulate(kemCipherText []byte) ([]byte, error) {

	if k.privateKeyInfo == nil {
		return nil, fmt.Errorf("go-pqc-wrapping: privateKey must be specified for decapsulation")
	}

	// now create a decapsulationKey based on the declared type
	//  then acquire the raw (decrypted) sharedKey
	var sharedKey []byte
	switch k.privateKeyInfo.PrivateKeyAlgorithm.Algorithm.String() {
	case pqcwrap.MLKEM768_OID.String():
		dk, err := mlkem.NewDecapsulationKey768(k.privateKeyInfo.PrivateKey)
		if err != nil {
			return nil, fmt.Errorf("go-pqc-wrapping: error reading mlkem private PEM: %w", err)
		}

		sharedKey, err = dk.Decapsulate(kemCipherText)
		if err != nil {
			return nil, fmt.Errorf("go-pqc-wrapping: error decapsulating: %w", err)
		}
	case pqcwrap.MLKEM1024_OID.String():
		dk, err := mlkem.NewDecapsulationKey1024(k.privateKeyInfo.PrivateKey)
		if err != nil {
			return nil, fmt.Errorf("go-pqc-wrapping: error reading mlkem private PEM: %w", err)
		}

		sharedKey, err = dk.Decapsulate(kemCipherText)
		if err != nil {
			return nil, fmt.Errorf("go-pqc-wrapping: error decapsulating: %w", err)
		}
	default:
		return nil, fmt.Errorf("go-pqc-wrapping: error unsupported algorithm %s", k.privateKeyInfo.PrivateKeyAlgorithm.Algorithm.String())
	}

	return sharedKey, nil
}
