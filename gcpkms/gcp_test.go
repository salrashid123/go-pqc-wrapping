package gcpkms

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	kms "cloud.google.com/go/kms/apiv1"
	wrapping "github.com/hashicorp/go-kms-wrapping/v2"
	pqcwrap "github.com/salrashid123/go-pqc-wrapping"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"
)

const (
	gcpkmsKeyURI    = "gcpkms://projects/core-eso/locations/global/keyRings/kem_kr/cryptoKeys/kem_key_1/cryptoKeyVersions/1"
	gcpkmsPublicKey = "../example/certs/pub-ml-kem-768-public-gcpkms.pem"
)

func TestEncryptDecryptGCPKMS768(t *testing.T) {

	ctx := context.Background()

	pubBytes, err := os.ReadFile(gcpkmsPublicKey)
	require.NoError(t, err)

	kr, err := NewKEM(pubBytes, "", nil)
	require.NoError(t, err)

	keyName := "bar"

	saJSON := os.Getenv("CICD_SA_JSON")

	tempDir := t.TempDir()
	filePath := filepath.Join(tempDir, "cert.json")

	err = os.WriteFile(filePath, []byte(saJSON), 0644)
	require.NoError(t, err)

	os.Setenv("GOOGLE_APPLICATION_CREDENTIALS", filePath)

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

	client, err := kms.NewKeyManagementClient(ctx)
	require.NoError(t, err)
	defer client.Close()

	kd, err := NewKEM(pubBytes, gcpkmsKeyURI, client)
	require.NoError(t, err)

	wrapperD := pqcwrap.NewWrapper()
	_, err = wrapperD.SetConfig(ctx, pqcwrap.WithProvider(kd))
	require.NoError(t, err)

	plaintext, err := wrapperD.Decrypt(ctx, newBlobInfo)
	require.NoError(t, err)

	require.Equal(t, keyName, newBlobInfo.KeyInfo.KeyId)

	require.Equal(t, dataToSeal, plaintext)
}

func TestEncryptDecryptGCPKMS768RemotePublicKey(t *testing.T) {

	ctx := context.Background()

	keyName := "bar"

	saJSON := os.Getenv("CICD_SA_JSON")

	tempDir := t.TempDir()
	filePath := filepath.Join(tempDir, "cert.json")

	err := os.WriteFile(filePath, []byte(saJSON), 0644)
	require.NoError(t, err)

	os.Setenv("GOOGLE_APPLICATION_CREDENTIALS", filePath)

	client, err := kms.NewKeyManagementClient(ctx)
	require.NoError(t, err)
	defer client.Close()

	kr, err := NewKEM(nil, gcpkmsKeyURI, client)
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

	kd, err := NewKEM(nil, gcpkmsKeyURI, client)
	require.NoError(t, err)

	wrapperD := pqcwrap.NewWrapper()
	_, err = wrapperD.SetConfig(ctx, pqcwrap.WithProvider(kd))
	require.NoError(t, err)

	plaintext, err := wrapperD.Decrypt(ctx, newBlobInfo)
	require.NoError(t, err)

	require.Equal(t, keyName, newBlobInfo.KeyInfo.KeyId)

	require.Equal(t, dataToSeal, plaintext)
}
