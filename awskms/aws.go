package awskms

import (
	"context"
	"crypto/mlkem"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	pqcwrap "github.com/salrashid123/go-pqc-wrapping"
)

type AWSKEM struct {
	pqcwrap.KEM
	kMSURI               string // needed to sign
	kMSClient            *kms.Client
	subjectPublicKeyInfo *pqcwrap.SubjectPublicKeyInfo
}

func NewKEM(publicKey []byte, kmsURI string, kmsClient *kms.Client) (*AWSKEM, error) {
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
		if strings.HasPrefix(kmsURI, "awskms://") {
			kmsName = strings.TrimPrefix(kmsURI, "awskms://")
		}

		pk, err := kmsClient.GetPublicKey(ctx, &kms.GetPublicKeyInput{
			KeyId: &kmsName,
		})
		if err != nil {
			return nil, fmt.Errorf("go-pqc-wrapping: error getting KMS Public Key %v", err)
		}
		_, err = asn1.Unmarshal(pk.PublicKey, &pukix)
		if err != nil {
			return nil, fmt.Errorf("go-pqc-wrapping: error unmarshalling subjectPublcKeyInfo %v", err)
		}
	} else {
		return nil, fmt.Errorf("go-pqc-wrapping: both public and private key cannot be nil")
	}
	return &AWSKEM{
		kMSURI:               kmsURI,
		kMSClient:            kmsClient,
		subjectPublicKeyInfo: &pukix,
	}, nil
}

func (k *AWSKEM) Encapsulate() (sharedKey []byte, ciphertext []byte, err error) {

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
func (k *AWSKEM) Decapsulate(kemCipherText []byte) ([]byte, error) {
	if k.kMSURI == "" || k.kMSClient == nil {
		return nil, fmt.Errorf("go-pqc-wrapping: KMSURI and KMS Client must be set for Decapsulate")
	}

	ctx := context.Background()

	kmsName := k.kMSURI
	if strings.HasPrefix(k.kMSURI, "awskms://") {
		kmsName = strings.TrimPrefix(k.kMSURI, "awskms://")
	} else {
		return nil, fmt.Errorf("go-pqc-wrapping: not a kms URI %s\n", kmsName)
	}

	resp, err := k.kMSClient.Decapsulate(ctx, &kms.DecapsulateInput{
		KeyId:                      &kmsName,
		SharedSecretCiphertextBlob: kemCipherText,
		EncapsulationAlgorithm:     types.EncapsulationAlgorithmSpecMlKem,
	})
	if err != nil {
		return nil, fmt.Errorf("go-pqc-wrapping:erro error decapsulating %v", err)
	}

	return resp.SharedSecret, nil
}

func (k *AWSKEM) GetOID() asn1.ObjectIdentifier {
	return k.subjectPublicKeyInfo.Algorithm.Algorithm
}
func (k *AWSKEM) GetSubjectPublicKeyInfo() *pqcwrap.SubjectPublicKeyInfo {
	return k.subjectPublicKeyInfo
}
func (k *AWSKEM) GetPrivateKeyInfo() (*pqcwrap.PrivateKeyInfo, error) {
	return nil, fmt.Errorf("KMS KEM does not support PrivateKeyInfo")
}
