package gcpkms

import (
	"context"
	"crypto/mlkem"
	"crypto/x509/pkix"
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
	kMSURI               string // needed to sign
	kMSClient            *cloudkms.KeyManagementClient
	subjectPublicKeyInfo *pqcwrap.SubjectPublicKeyInfo
}

func NewKEM(publicKey []byte, kmsURI string, kmsClient *cloudkms.KeyManagementClient) (*GCPKEM, error) {
	var pukix pqcwrap.SubjectPublicKeyInfo
	if publicKey != nil {
		pubPEMblock, rest := pem.Decode(publicKey)
		if len(rest) != 0 {
			return nil, fmt.Errorf("go-pqc-wrapping: error decoding provided as PEM")
		}

		if rest, err := asn1.Unmarshal(pubPEMblock.Bytes, &pukix); err != nil {
			return nil, fmt.Errorf("go-pqc-wrapping: error unmarshaling public PEM to asn1: %w", err)
		} else if len(rest) != 0 {
			return nil, fmt.Errorf("go-pqc-wrapping: error unmarshaling publicKey PEM; rest not null")
		}
	} else if kmsURI != "" && kmsClient != nil {
		ctx := context.Background()
		kmsName := kmsURI
		if strings.HasPrefix(kmsURI, "gcpkms://") {
			kmsName = strings.TrimPrefix(kmsURI, "gcpkms://")
		}
		pk, err := kmsClient.GetPublicKey(ctx, &kmspb.GetPublicKeyRequest{
			Name:            kmsName,
			PublicKeyFormat: kmspb.PublicKey_NIST_PQC})
		if err != nil {
			return nil, fmt.Errorf("go-pqc-wrapping: error getting KMS Public Key %v", err)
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

		pukix = pqcwrap.SubjectPublicKeyInfo{
			Algorithm: pkix.AlgorithmIdentifier{
				Algorithm: alg,
			},
			PublicKey: asn1.BitString{
				Bytes:     pk.PublicKey.Data,
				BitLength: len(pk.PublicKey.Data) * 8,
			},
		}
	} else {
		return nil, fmt.Errorf("go-pqc-wrapping: both public and private key cannot be nil")
	}
	return &GCPKEM{
		kMSURI:               kmsURI,
		kMSClient:            kmsClient,
		subjectPublicKeyInfo: &pukix,
	}, nil
}

func (k *GCPKEM) GetOID() asn1.ObjectIdentifier {
	return k.subjectPublicKeyInfo.Algorithm.Algorithm
}
func (k *GCPKEM) GetSubjectPublicKeyInfo() *pqcwrap.SubjectPublicKeyInfo {
	return k.subjectPublicKeyInfo
}
func (k *GCPKEM) GetPrivateKeyInfo() (*pqcwrap.PrivateKeyInfo, error) {
	return nil, fmt.Errorf("KMS KEM does not support PrivateKeyInfo")
}

func (k *GCPKEM) Encapsulate() (sharedKey []byte, ciphertext []byte, err error) {

	sp := k.GetSubjectPublicKeyInfo()
	var kemCipherText []byte
	var kemSharedSecret []byte

	// initialize an encapsulation key based on the type
	// then acquire the kem ciphertext and the sharedkey
	switch sp.Algorithm.Algorithm.String() {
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
		return nil, nil, fmt.Errorf("go-pqc-wrapping: error unsupported algorithm %s", sp.Algorithm.Algorithm.String())
	}

	return kemSharedSecret, kemCipherText, nil
}

func (k *GCPKEM) Decapsulate(kemCipherText []byte) ([]byte, error) {
	if k.kMSURI == "" || k.kMSClient == nil {
		return nil, fmt.Errorf("go-pqc-wrapping: KMSURI and KMS Client must be set for Decapsulate")
	}

	ctx := context.Background()

	kmsName := k.kMSURI
	if strings.HasPrefix(k.kMSURI, "gcpkms://") {
		kmsName = strings.TrimPrefix(k.kMSURI, "gcpkms://")
	} else {
		return nil, fmt.Errorf("go-pqc-wrapping: not a kms URI %s\n", kmsName)
	}

	resp, err := k.kMSClient.Decapsulate(ctx, &kmspb.DecapsulateRequest{
		Name:       kmsName,
		Ciphertext: kemCipherText,
	})
	if err != nil {
		return nil, fmt.Errorf("go-pqc-wrapping: error decapsulating with KMS %v", err)
	}

	return resp.SharedSecret, nil
}
