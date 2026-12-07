package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"

	wrapping "github.com/hashicorp/go-kms-wrapping/v2"
	pqcwrap "github.com/salrashid123/go-pqc-wrapping"
	kemp "github.com/salrashid123/go-pqc-wrapping/kem"
	"google.golang.org/protobuf/encoding/protojson"
)

const ()

var (
	publicKey     = flag.String("publicKey", "certs/pub-ml-kem-768-bare-seed.pem", "Public Key")
	dataToEncrypt = flag.String("dataToEncrypt", "foo", "data to encrypt")
	encryptedBlob = flag.String("encryptedBlob", "/tmp/encrypted.json", "Encrypted Blob")
)

const ()

func main() {
	flag.Parse()

	ctx := context.Background()

	pubPEMBytes, err := os.ReadFile(*publicKey)
	if err != nil {
		log.Fatal(err)
	}

	kr, err := kemp.NewKEM(pubPEMBytes, nil)
	if err != nil {
		log.Fatal(err)
	}

	wrapper := pqcwrap.NewWrapper()
	_, err = wrapper.SetConfig(ctx, pqcwrap.WithProvider(kr), pqcwrap.WithKeyName("myname"))
	if err != nil {
		log.Fatal(err)
	}

	aad := []byte("myaad")

	blobInfo, err := wrapper.Encrypt(ctx, []byte(*dataToEncrypt), wrapping.WithAad(aad))
	if err != nil {
		log.Fatal(err)
	}

	fmt.Printf("Encrypted: %s\n", base64.StdEncoding.EncodeToString(blobInfo.Ciphertext))

	b, err := protojson.Marshal(blobInfo)
	if err != nil {
		log.Fatal(err)
	}

	var prettyJSON bytes.Buffer
	err = json.Indent(&prettyJSON, b, "", "\t")
	if err != nil {
		log.Fatal(err)
	}

	fmt.Printf("Marshalled encryptedBlob: %s\n", prettyJSON.String())

	err = os.WriteFile(*encryptedBlob, b, 0666)
	if err != nil {
		log.Fatal(err)
	}

}
