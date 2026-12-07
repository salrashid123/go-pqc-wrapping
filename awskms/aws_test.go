package awskms

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"testing"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	wrapping "github.com/hashicorp/go-kms-wrapping/v2"
	pqcwrap "github.com/salrashid123/go-pqc-wrapping"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"
)

const (
	awsconfigkmsKeyURI = "awskms://arn:aws:kms:us-east-2:291738886548:key/44bf6a95-1106-42bc-b6d8-fe1fc724c3f7"
	awskmsPublicKey    = "../example/certs/pub-ml-kem-768-public-awskms.pem"
)

func TestEncryptDecryptAWSKMS768(t *testing.T) {

	ctx := context.Background()

	pubBytes, err := os.ReadFile(awskmsPublicKey)
	require.NoError(t, err)

	keyName := "bar"

	access_key_id := os.Getenv("CICD_AWS_ACCESS_KEY")
	access_secret_id := os.Getenv("CICD_AWS_ACCESS_SECRET")
	aws_region := os.Getenv("CICD_AWS_REGION")

	os.Setenv("AWS_ACCESS_KEY_ID", access_key_id)
	os.Setenv("AWS_SECRET_ACCESS_KEY", access_secret_id)
	os.Setenv("AWS_REGION", aws_region)

	kr, err := NewKEM(pubBytes, "", nil)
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

	cfg, err := config.LoadDefaultConfig(context.TODO())
	require.NoError(t, err)

	kmsClient := kms.NewFromConfig(cfg)

	kd, err := NewKEM(nil, awsconfigkmsKeyURI, kmsClient)
	require.NoError(t, err)

	wrapperD := pqcwrap.NewWrapper()
	_, err = wrapperD.SetConfig(ctx, pqcwrap.WithProvider(kd))
	require.NoError(t, err)

	plaintext, err := wrapperD.Decrypt(ctx, newBlobInfo)
	require.NoError(t, err)

	require.Equal(t, keyName, newBlobInfo.KeyInfo.KeyId)

	require.Equal(t, dataToSeal, plaintext)
}

func TestEncryptDecryptGCPAWSKMS768RemotePublicKey(t *testing.T) {

	ctx := context.Background()

	keyName := "bar"

	access_key_id := os.Getenv("CICD_AWS_ACCESS_KEY")
	access_secret_id := os.Getenv("CICD_AWS_ACCESS_SECRET")
	aws_region := os.Getenv("CICD_AWS_REGION")

	os.Setenv("AWS_ACCESS_KEY_ID", access_key_id)
	os.Setenv("AWS_SECRET_ACCESS_KEY", access_secret_id)
	os.Setenv("AWS_REGION", aws_region)

	cfg, err := config.LoadDefaultConfig(context.TODO())
	require.NoError(t, err)

	kmsClient := kms.NewFromConfig(cfg)
	kr, err := NewKEM(nil, awsconfigkmsKeyURI, kmsClient)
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

	kd, err := NewKEM(nil, awsconfigkmsKeyURI, kmsClient)
	require.NoError(t, err)

	wrapperD := pqcwrap.NewWrapper()
	_, err = wrapperD.SetConfig(ctx, pqcwrap.WithProvider(kd))
	require.NoError(t, err)

	plaintext, err := wrapperD.Decrypt(ctx, newBlobInfo)
	require.NoError(t, err)

	require.Equal(t, keyName, newBlobInfo.KeyInfo.KeyId)

	require.Equal(t, dataToSeal, plaintext)
}
