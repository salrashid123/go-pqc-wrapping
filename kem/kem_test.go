package kem

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"testing"

	wrapping "github.com/hashicorp/go-kms-wrapping/v2"
	pqcwrap "github.com/salrashid123/go-pqc-wrapping"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"
)

const (
	bareSeedPublicPEM768  = "../example/certs/pub-ml-kem-768-bare-seed.pem"
	bareSeedPrivatePEM768 = "../example/certs/priv-ml-kem-768-bare-seed.pem"

	bareSeedPublic2PEM768  = "../example/certs/pub-ml-kem-768-bare-seed_2.pem"
	bareSeedPrivate2PEM768 = "../example/certs/priv-ml-kem-768-bare-seed_2.pem"

	seedPrivPrivatePEM768 = "../example/certs/seed-only-768.pem"
)

func TestEncryptDecrypt768(t *testing.T) {

	ctx := context.Background()

	pubBytes, err := os.ReadFile(bareSeedPublicPEM768)
	require.NoError(t, err)

	privBytes, err := os.ReadFile(bareSeedPrivatePEM768)
	require.NoError(t, err)

	keyName := "bar"

	kr, err := NewKEM(pubBytes, nil)
	require.NoError(t, err)

	wrapper := pqcwrap.NewWrapper()
	_, err = wrapper.SetConfig(ctx, pqcwrap.WithProvider(kr), pqcwrap.WithKeyName(keyName))
	require.NoError(t, err)

	dataToSeal := []byte("foo")

	blobInfo, err := wrapper.Encrypt(ctx, dataToSeal)
	require.NoError(t, err)

	b, err := protojson.Marshal(blobInfo)
	require.NoError(t, err)

	var prettyJSON bytes.Buffer
	err = json.Indent(&prettyJSON, b, "", "\t")
	require.NoError(t, err)

	newBlobInfo := &wrapping.BlobInfo{}
	err = protojson.Unmarshal(b, newBlobInfo)
	require.NoError(t, err)

	wrapperD := pqcwrap.NewWrapper()

	krd, err := NewKEM(nil, privBytes)
	require.NoError(t, err)

	_, err = wrapperD.SetConfig(ctx, pqcwrap.WithProvider(krd))
	require.NoError(t, err)

	plaintext, err := wrapperD.Decrypt(ctx, newBlobInfo)
	require.NoError(t, err)

	require.Equal(t, keyName, newBlobInfo.KeyInfo.KeyId)

	require.Equal(t, dataToSeal, plaintext)
}

func TestEncryptDerivedPublicKey768(t *testing.T) {

	ctx := context.Background()

	privBytes, err := os.ReadFile(bareSeedPrivatePEM768)
	require.NoError(t, err)

	keyName := "bar"

	kr, err := NewKEM(nil, privBytes)
	require.NoError(t, err)

	wrapper := pqcwrap.NewWrapper()
	_, err = wrapper.SetConfig(ctx, pqcwrap.WithProvider(kr), pqcwrap.WithKeyName(keyName))
	require.NoError(t, err)

	dataToSeal := []byte("foo")

	blobInfo, err := wrapper.Encrypt(ctx, dataToSeal)
	require.NoError(t, err)

	b, err := protojson.Marshal(blobInfo)
	require.NoError(t, err)

	var prettyJSON bytes.Buffer
	err = json.Indent(&prettyJSON, b, "", "\t")
	require.NoError(t, err)

	newBlobInfo := &wrapping.BlobInfo{}
	err = protojson.Unmarshal(b, newBlobInfo)
	require.NoError(t, err)

	wrapperD := pqcwrap.NewWrapper()

	krd, err := NewKEM(nil, privBytes)
	require.NoError(t, err)

	_, err = wrapperD.SetConfig(ctx, pqcwrap.WithProvider(krd))
	require.NoError(t, err)

	plaintext, err := wrapperD.Decrypt(ctx, newBlobInfo)
	require.NoError(t, err)

	require.Equal(t, keyName, newBlobInfo.KeyInfo.KeyId)

	require.Equal(t, dataToSeal, plaintext)
}

func TestEncryptDecrypt768Fail(t *testing.T) {

	ctx := context.Background()

	pubBytes, err := os.ReadFile(bareSeedPublic2PEM768)
	require.NoError(t, err)

	privBytes, err := os.ReadFile(bareSeedPrivatePEM768)
	require.NoError(t, err)

	keyName := "bar"

	kr, err := NewKEM(pubBytes, nil)
	require.NoError(t, err)

	wrapper := pqcwrap.NewWrapper()
	_, err = wrapper.SetConfig(ctx, pqcwrap.WithProvider(kr), pqcwrap.WithKeyName(keyName))
	require.NoError(t, err)

	dataToSeal := []byte("foo")

	blobInfo, err := wrapper.Encrypt(ctx, dataToSeal)
	require.NoError(t, err)

	b, err := protojson.Marshal(blobInfo)
	require.NoError(t, err)

	var prettyJSON bytes.Buffer
	err = json.Indent(&prettyJSON, b, "", "\t")
	require.NoError(t, err)

	newBlobInfo := &wrapping.BlobInfo{}
	err = protojson.Unmarshal(b, newBlobInfo)
	require.NoError(t, err)

	kd, err := NewKEM(nil, privBytes)
	require.NoError(t, err)

	wrapperD := pqcwrap.NewWrapper()
	_, err = wrapperD.SetConfig(ctx, pqcwrap.WithProvider(kd))
	require.NoError(t, err)

	_, err = wrapperD.Decrypt(ctx, newBlobInfo)
	require.Error(t, err)

}

func TestWrapperPrivateKeyFail(t *testing.T) {

	ctx := context.Background()

	pubBytes, err := os.ReadFile(bareSeedPublicPEM768)
	require.NoError(t, err)

	privBytes, err := os.ReadFile(seedPrivPrivatePEM768)
	require.NoError(t, err)

	keyName := "bar"

	kr, err := NewKEM(pubBytes, nil)
	require.NoError(t, err)

	wrapper := pqcwrap.NewWrapper()
	_, err = wrapper.SetConfig(ctx, pqcwrap.WithProvider(kr), pqcwrap.WithKeyName(keyName))
	require.NoError(t, err)

	dataToSeal := []byte("foo")

	blobInfo, err := wrapper.Encrypt(ctx, dataToSeal)
	require.NoError(t, err)

	b, err := protojson.Marshal(blobInfo)
	require.NoError(t, err)

	var prettyJSON bytes.Buffer
	err = json.Indent(&prettyJSON, b, "", "\t")
	require.NoError(t, err)

	newBlobInfo := &wrapping.BlobInfo{}
	err = protojson.Unmarshal(b, newBlobInfo)
	require.NoError(t, err)

	_, err = NewKEM(nil, privBytes)
	require.Error(t, err)

}

func TestAAD(t *testing.T) {

	ctx := context.Background()

	pubBytes, err := os.ReadFile(bareSeedPublicPEM768)
	require.NoError(t, err)

	privBytes, err := os.ReadFile(bareSeedPrivatePEM768)
	require.NoError(t, err)

	keyName := "bar"

	kr, err := NewKEM(pubBytes, nil)
	require.NoError(t, err)

	kd, err := NewKEM(nil, privBytes)
	require.NoError(t, err)

	tests := []struct {
		name          string
		aadEncrypt    []byte
		aadDecrypt    []byte
		shouldSucceed bool
	}{
		{"aadSucceed", []byte("myaad"), []byte("myaad"), true},
		{"aadFail", []byte("myaad"), []byte("bar"), false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			wrapper := pqcwrap.NewWrapper()
			_, err = wrapper.SetConfig(ctx, pqcwrap.WithProvider(kr), pqcwrap.WithKeyName(keyName))
			require.NoError(t, err)

			dataToSeal := []byte("foo")

			blobInfo, err := wrapper.Encrypt(ctx, dataToSeal, wrapping.WithAad(tc.aadEncrypt))
			require.NoError(t, err)

			b, err := protojson.Marshal(blobInfo)
			require.NoError(t, err)

			var prettyJSON bytes.Buffer
			err = json.Indent(&prettyJSON, b, "", "\t")
			require.NoError(t, err)

			newBlobInfo := &wrapping.BlobInfo{}
			err = protojson.Unmarshal(b, newBlobInfo)
			require.NoError(t, err)

			wrapperD := pqcwrap.NewWrapper()
			_, err = wrapperD.SetConfig(ctx, pqcwrap.WithProvider(kd))
			require.NoError(t, err)

			_, err = wrapperD.Decrypt(ctx, newBlobInfo, wrapping.WithAad(tc.aadDecrypt))
			if tc.shouldSucceed {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}

		})
	}

}

func TestClientDataGlobal(t *testing.T) {

	ctx := context.Background()

	pubBytes, err := os.ReadFile(bareSeedPublicPEM768)
	require.NoError(t, err)

	privBytes, err := os.ReadFile(bareSeedPrivatePEM768)
	require.NoError(t, err)

	kr, err := NewKEM(pubBytes, nil)
	require.NoError(t, err)

	kd, err := NewKEM(nil, privBytes)
	require.NoError(t, err)

	keyName := "bar"

	tests := []struct {
		name              string
		clientDataEncrypt string
		clientDataDecrypt string

		shouldSucceed bool
	}{
		{"ClientDataGlobalSucceed", "{\"provider\": \"provider1\"}", "{\"provider\": \"provider1\"}", true},
		{"ClientDataGlobalFail", "{\"provider\": \"provider1\"}", "{\"provider\": \"provider2\"}", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			wrapper := pqcwrap.NewWrapper()
			_, err = wrapper.SetConfig(ctx, pqcwrap.WithProvider(kr), pqcwrap.WithKeyName(keyName), pqcwrap.WithClientData(tc.clientDataEncrypt))
			require.NoError(t, err)

			dataToSeal := []byte("foo")

			blobInfo, err := wrapper.Encrypt(ctx, dataToSeal)
			require.NoError(t, err)

			b, err := protojson.Marshal(blobInfo)
			require.NoError(t, err)

			var prettyJSON bytes.Buffer
			err = json.Indent(&prettyJSON, b, "", "\t")
			require.NoError(t, err)

			newBlobInfo := &wrapping.BlobInfo{}
			err = protojson.Unmarshal(b, newBlobInfo)
			require.NoError(t, err)

			wrapperD := pqcwrap.NewWrapper()
			_, err = wrapperD.SetConfig(ctx, pqcwrap.WithProvider(kd), pqcwrap.WithClientData(tc.clientDataDecrypt))
			require.NoError(t, err)

			_, err = wrapperD.Decrypt(ctx, newBlobInfo)
			if tc.shouldSucceed {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
		})
	}

}

func TestClientDataLocal(t *testing.T) {

	ctx := context.Background()

	pubBytes, err := os.ReadFile(bareSeedPublicPEM768)
	require.NoError(t, err)

	privBytes, err := os.ReadFile(bareSeedPrivatePEM768)
	require.NoError(t, err)

	kr, err := NewKEM(pubBytes, nil)
	require.NoError(t, err)

	kd, err := NewKEM(nil, privBytes)
	require.NoError(t, err)

	keyName := "bar"

	tests := []struct {
		name              string
		clientDataEncrypt string
		clientDataDecrypt string

		shouldSucceed bool
	}{
		{"ClientDataGlobalSucceed", "{\"provider\": \"provider1\"}", "{\"provider\": \"provider1\"}", true},
		{"ClientDataGlobalFail", "{\"provider\": \"provider1\"}", "{\"provider\": \"provider2\"}", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			wrapper := pqcwrap.NewWrapper()
			_, err = wrapper.SetConfig(ctx, pqcwrap.WithProvider(kr), pqcwrap.WithKeyName(keyName))
			require.NoError(t, err)

			dataToSeal := []byte("foo")

			blobInfo, err := wrapper.Encrypt(ctx, dataToSeal, pqcwrap.WithClientData(tc.clientDataEncrypt))
			require.NoError(t, err)

			b, err := protojson.Marshal(blobInfo)
			require.NoError(t, err)

			var prettyJSON bytes.Buffer
			err = json.Indent(&prettyJSON, b, "", "\t")
			require.NoError(t, err)

			newBlobInfo := &wrapping.BlobInfo{}
			err = protojson.Unmarshal(b, newBlobInfo)
			require.NoError(t, err)

			wrapperD := pqcwrap.NewWrapper()
			_, err = wrapperD.SetConfig(ctx, pqcwrap.WithProvider(kd))
			require.NoError(t, err)

			_, err = wrapperD.Decrypt(ctx, newBlobInfo, pqcwrap.WithClientData(tc.clientDataDecrypt))
			if tc.shouldSucceed {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
		})
	}
}

func TestClientDataMix(t *testing.T) {

	ctx := context.Background()

	pubBytes, err := os.ReadFile(bareSeedPublicPEM768)
	require.NoError(t, err)

	privBytes, err := os.ReadFile(bareSeedPrivatePEM768)
	require.NoError(t, err)

	kr, err := NewKEM(pubBytes, nil)
	require.NoError(t, err)

	kd, err := NewKEM(nil, privBytes)
	require.NoError(t, err)
	keyName := "bar"

	tests := []struct {
		name              string
		clientDataEncrypt string
		clientDataDecrypt string

		shouldSucceed bool
	}{
		{"ClientDataGlobalSucceed", "{\"provider\": \"provider1\"}", "{\"provider\": \"provider1\"}", true},
		{"ClientDataGlobalFail", "{\"provider\": \"provider1\"}", "{\"provider\": \"provider2\"}", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			wrapper := pqcwrap.NewWrapper()
			_, err = wrapper.SetConfig(ctx, pqcwrap.WithProvider(kr), pqcwrap.WithKeyName(keyName), pqcwrap.WithClientData(tc.clientDataEncrypt))
			require.NoError(t, err)

			dataToSeal := []byte("foo")

			blobInfo, err := wrapper.Encrypt(ctx, dataToSeal)
			require.NoError(t, err)

			b, err := protojson.Marshal(blobInfo)
			require.NoError(t, err)

			var prettyJSON bytes.Buffer
			err = json.Indent(&prettyJSON, b, "", "\t")
			require.NoError(t, err)

			newBlobInfo := &wrapping.BlobInfo{}
			err = protojson.Unmarshal(b, newBlobInfo)
			require.NoError(t, err)

			wrapperD := pqcwrap.NewWrapper()
			_, err = wrapperD.SetConfig(ctx, pqcwrap.WithProvider(kd))
			require.NoError(t, err)

			_, err = wrapperD.Decrypt(ctx, newBlobInfo, pqcwrap.WithClientData(tc.clientDataDecrypt))
			if tc.shouldSucceed {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
		})
	}
}
