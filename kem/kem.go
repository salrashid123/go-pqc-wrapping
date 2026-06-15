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
	PublicKey  []byte
	PrivateKey []byte
	oid        asn1.ObjectIdentifier
}

func (k *MLKEM) OID() (asn1.ObjectIdentifier, error) {
	if k.oid != nil {
		return k.oid, nil
	}
	if k.PublicKey != nil {
		// acquire the ML-kem public key in PEM format
		pubPEMblock, rest := pem.Decode([]byte(k.PublicKey))
		if len(rest) != 0 {
			return nil, fmt.Errorf("go-pqc-wrapping: error decoding provided as PEM")
		}
		var pkix pqcwrap.PkixPubKey
		if rest, err := asn1.Unmarshal(pubPEMblock.Bytes, &pkix); err != nil {
			return nil, fmt.Errorf("go-pqc-wrapping: error unmarshaling public PEM to asn1: %w", err)
		} else if len(rest) != 0 {
			return nil, fmt.Errorf("go-pqc-wrapping: error unmarshaling publicKey PEM; rest not null")
		}
		k.oid = pkix.Algorithm.Algorithm
		return pkix.Algorithm.Algorithm, nil
	} else if k.PrivateKey != nil {
		prPEMblock, rest := pem.Decode([]byte(k.PrivateKey))
		if len(rest) != 0 {
			return nil, fmt.Errorf("go-pqc-wrapping: error getting private PEM")
		}

		var prkix pqcwrap.PkixPrivKey
		if rest, err := asn1.Unmarshal(prPEMblock.Bytes, &prkix); err != nil {
			return nil, fmt.Errorf("go-pqc-wrapping: failed to unmarshal private key")
		} else if len(rest) != 0 {
			return nil, fmt.Errorf("go-pqc-wrapping: failed to decode private key PEM rest")
		}
		k.oid = prkix.Algorithm.Algorithm
		return prkix.Algorithm.Algorithm, nil
	}
	return nil, fmt.Errorf("go-pqc-wrapping: public or private key must be set")

}

func (k *MLKEM) Encapsulate() (sharedKey []byte, ciphertext []byte, err error) {
	// acquire the ML-kem public key in PEM format
	pubPEMblock, rest := pem.Decode(k.PublicKey)
	if len(rest) != 0 {
		return nil, nil, fmt.Errorf("go-pqc-wrapping: error decoding provided as PEM")
	}
	var pkix pqcwrap.PkixPubKey
	if rest, err := asn1.Unmarshal(pubPEMblock.Bytes, &pkix); err != nil {
		return nil, nil, fmt.Errorf("go-pqc-wrapping: error unmarshaling public PEM to asn1: %w", err)
	} else if len(rest) != 0 {
		return nil, nil, fmt.Errorf("go-pqc-wrapping: error unmarshaling publicKey PEM; rest not null")
	}

	var kemCipherText []byte
	var kemSharedSecret []byte

	// initialize an encapsulation key based on the type
	// then acquire the kem ciphertext and the sharedkey
	switch pkix.Algorithm.Algorithm.String() {
	case pqcwrap.MLKEM768_OID.String():
		ek, err := mlkem.NewEncapsulationKey768(pkix.PublicKey.Bytes)
		if err != nil {
			return nil, nil, fmt.Errorf("go-pqc-wrapping: error creating encapsulation key %v", err)
		}
		kemSharedSecret, kemCipherText = ek.Encapsulate()
	case pqcwrap.MLKEM1024_OID.String():
		ek, err := mlkem.NewEncapsulationKey1024(pkix.PublicKey.Bytes)
		if err != nil {
			return nil, nil, fmt.Errorf("go-pqc-wrapping: error creating encapsulation key %v", err)
		}
		kemSharedSecret, kemCipherText = ek.Encapsulate()
	default:
		return nil, nil, fmt.Errorf("go-pqc-wrapping: error unsupported algorithm %s", pkix.Algorithm.Algorithm.String())
	}

	return kemSharedSecret, kemCipherText, nil
}

func (k *MLKEM) Decapsulate(kemCipherText []byte) ([]byte, error) {
	if k.PrivateKey == nil {
		return nil, fmt.Errorf("go-pqc-wrapping: Private key must be set for Decapsulate")
	}
	prPEMblock, rest := pem.Decode(k.PrivateKey)
	if len(rest) != 0 {
		return nil, fmt.Errorf("go-pqc-wrapping: error decoding PEM:")
	}

	var prkix pqcwrap.PkixPrivKey
	if rest, err := asn1.Unmarshal(prPEMblock.Bytes, &prkix); err != nil {
		return nil, fmt.Errorf("go-pqc-wrapping: failed to unmarshal private key %v", err)
	} else if len(rest) != 0 {
		return nil, fmt.Errorf("go-pqc-wrapping: failed to decode private key PEM rest")
	}

	// now create a decapsulationKey based on the declared type
	//  then acquire the raw (decrypted) sharedKey
	var sharedKey []byte
	switch prkix.Algorithm.Algorithm.String() {
	case pqcwrap.MLKEM768_OID.String():
		dk, err := mlkem.NewDecapsulationKey768(prkix.PrivateKey)
		if err != nil {
			return nil, fmt.Errorf("go-pqc-wrapping: error reading mlkem private PEM: %w", err)
		}

		sharedKey, err = dk.Decapsulate(kemCipherText)
		if err != nil {
			return nil, fmt.Errorf("go-pqc-wrapping: error decapsulating: %w", err)
		}
	case pqcwrap.MLKEM1024_OID.String():
		dk, err := mlkem.NewDecapsulationKey1024(prkix.PrivateKey)
		if err != nil {
			return nil, fmt.Errorf("go-pqc-wrapping: error reading mlkem private PEM: %w", err)
		}

		sharedKey, err = dk.Decapsulate(kemCipherText)
		if err != nil {
			return nil, fmt.Errorf("go-pqc-wrapping: error decapsulating: %w", err)
		}
	default:
		return nil, fmt.Errorf("go-pqc-wrapping: error unsupported algorithm %s", prkix.Algorithm.Algorithm.String())
	}

	return sharedKey, nil
}
