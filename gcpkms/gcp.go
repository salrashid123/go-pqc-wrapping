package gcpkms

import (
	"context"
	"crypto/mlkem"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"strings"

	cloudkms "cloud.google.com/go/kms/apiv1"
	"cloud.google.com/go/kms/apiv1/kmspb"
	pqcwrap "github.com/salrashid123/go-pqc-wrapping"
)

type GCPKEM struct {
	pqcwrap.KEM
	PublicKey []byte
	KMSURI    string // needed to sign
	KMSClient *cloudkms.KeyManagementClient
	oid       asn1.ObjectIdentifier
}

func (k *GCPKEM) OID() (asn1.ObjectIdentifier, error) {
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
	} else if k.KMSURI != "" && k.KMSClient != nil {

		ctx := context.Background()
		pk, err := k.KMSClient.GetPublicKey(ctx, &kmspb.GetPublicKeyRequest{
			Name:            k.KMSURI,
			PublicKeyFormat: kmspb.PublicKey_NIST_PQC})
		if err != nil {
			return nil, fmt.Errorf("go-pqc-wrapping: error unmarshaling publicKey PEM; rest not null")
		}

		var alg asn1.ObjectIdentifier
		switch pk.Algorithm {
		case kmspb.CryptoKeyVersion_ML_KEM_768:
			alg = pqcwrap.MLKEM768_OID
		case kmspb.CryptoKeyVersion_ML_KEM_1024:
			alg = pqcwrap.MLKEM1024_OID
		default:
			return nil, fmt.Errorf("go-pqc-wrapping: error unsupported algorithm %s", pk.Algorithm)
		}

		return alg, nil
	}
	return nil, fmt.Errorf("go-pqc-wrapping: public or private key must be set")

}

func (k *GCPKEM) Encapsulate() (sharedKey []byte, ciphertext []byte, err error) {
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

func (k *GCPKEM) Decapsulate(kemCipherText []byte) ([]byte, error) {
	if k.KMSURI == "" || k.KMSClient == nil {
		return nil, fmt.Errorf("go-pqc-wrapping: KMSURI and KMS Client must be set for Decapsulate")
	}

	ctx := context.Background()

	kmsName := k.KMSURI
	if strings.HasPrefix(k.KMSURI, "gcpkms://") {
		kmsName = strings.TrimPrefix(k.KMSURI, "gcpkms://")
	}

	resp, err := k.KMSClient.Decapsulate(ctx, &kmspb.DecapsulateRequest{
		Name:       kmsName,
		Ciphertext: kemCipherText,
	})
	if err != nil {
		return nil, fmt.Errorf("go-pqc-wrapping: error decapsulating with KMS %v", err)
	}

	return resp.SharedSecret, nil
}
