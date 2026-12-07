package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"

	kms "cloud.google.com/go/kms/apiv1"
	wrapping "github.com/hashicorp/go-kms-wrapping/v2"
	pqcwrap "github.com/salrashid123/go-pqc-wrapping"
	gcpkms "github.com/salrashid123/go-pqc-wrapping/gcpkms"
	"google.golang.org/protobuf/encoding/protojson"
)

const ()

var (
	kmsURI        = flag.String("kmsURI", "gcpkms://projects/core-eso/locations/global/keyRings/kem_kr/cryptoKeys/kem_key_1/cryptoKeyVersions/1", "PrivateKey Key on KMS")
	encryptedBlob = flag.String("encryptedBlob", "/tmp/encrypted.json", "Encrypted Blob")
)

func main() {
	flag.Parse()

	ctx := context.Background()

	client, err := kms.NewKeyManagementClient(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "go-pqc-wrapping: error creating GCP KMS client %v", err)
		os.Exit(1)
	}
	defer client.Close()
	kr, err := gcpkms.NewKEM(nil, *kmsURI, client)
	if err != nil {
		log.Fatal(err)
	}

	wrapper := pqcwrap.NewWrapper()
	_, err = wrapper.SetConfig(ctx,
		pqcwrap.WithProvider(kr),
	)
	if err != nil {
		log.Fatal(err)
	}

	b, err := os.ReadFile(*encryptedBlob)
	if err != nil {
		log.Fatal(err)
	}

	aad := []byte("myaad")

	newBlobInfo := &wrapping.BlobInfo{}
	err = protojson.Unmarshal(b, newBlobInfo)
	if err != nil {
		log.Fatal(err)
	}

	plaintext, err := wrapper.Decrypt(ctx, newBlobInfo, wrapping.WithAad(aad))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Decrypted %s\n", string(plaintext))

}
