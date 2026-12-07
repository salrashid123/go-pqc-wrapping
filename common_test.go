package pqcwrap

import (
	"bytes"
	"encoding/asn1"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

const ()

var ()

func TestSubjectPublicKeyInfo(t *testing.T) {

	tests := []struct {
		name    string
		keyfile string
		oid     asn1.ObjectIdentifier
	}{
		{"pub-ml-kem-768-bare-seed", "./example/certs/pub-ml-kem-768-bare-seed.pem", MLKEM768_OID},
		{"pub-ml-kem-1024-bare-seed", "./example/certs/pub-ml-kem-1024-bare-seed.pem", MLKEM1024_OID},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			pubBytes, err := os.ReadFile(tc.keyfile)
			require.NoError(t, err)

			k, oid, err := GetEncapsulationKeyFromSubjectPublicKeyInfoPEM(pubBytes)
			require.NoError(t, err)

			require.Equal(t, oid, tc.oid)

			b, err := GetSubjectPublicKeyInfoPEMFromEncapsulationKey(k, tc.oid)
			require.NoError(t, err)

			require.Equal(t, bytes.TrimSpace(pubBytes), bytes.TrimSpace(b))

		})

	}
}

func TestPrivateKeyInfo(t *testing.T) {

	tests := []struct {
		name    string
		keyfile string
		oid     asn1.ObjectIdentifier
	}{
		{"priv-ml-kem-768-bare-seed", "./example/certs/priv-ml-kem-768-bare-seed.pem", MLKEM768_OID},
		{"priv-ml-kem-1024-bare-seed", "./example/certs/priv-ml-kem-1024-bare-seed.pem", MLKEM1024_OID},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			privBytes, err := os.ReadFile(tc.keyfile)
			require.NoError(t, err)

			k, oid, err := GetDecapsulationKeyFromPrivateKeyInfoPEM(privBytes)
			require.NoError(t, err)

			require.Equal(t, oid, tc.oid)

			b, err := GetPrivateKeyInfoPEMFromDecapsulationKey(k, tc.oid)
			require.NoError(t, err)

			require.Equal(t, bytes.TrimSpace(privBytes), bytes.TrimSpace(b))

		})

	}
}
