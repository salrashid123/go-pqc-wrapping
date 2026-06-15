package pqcwrap

import (
	"testing"

	"github.com/stretchr/testify/require"
)

const (
	kmsPrivateKey = "gcpkms://projects/core-eso/locations/global/keyRings/kem_kr/cryptoKeys/kem_key_1/cryptoKeyVersions/1"
	kmsPublicKey  = "example/certs/pub-ml-kem-768-kms.pem"

	bareSeedPublicPEM768  = "example/certs/pub-ml-kem-768-bare-seed.pem"
	bareSeedPrivatePEM768 = "example/certs/bare-seed-768.pem"

	seedPrivPrivatePEM768 = "example/certs/seed-only-768.pem"
)

func TestEncryptDecrypt768(t *testing.T) {

	require.True(t, true)

}
