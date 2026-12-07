package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	kms "cloud.google.com/go/kms/apiv1"
	wrapping "github.com/hashicorp/go-kms-wrapping/v2"
	pqcwrap "github.com/salrashid123/go-pqc-wrapping"

	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	awskmsclient "github.com/aws/aws-sdk-go-v2/service/kms"
	awskms "github.com/salrashid123/go-pqc-wrapping/awskms"

	gcpkms "github.com/salrashid123/go-pqc-wrapping/gcpkms"
	kemp "github.com/salrashid123/go-pqc-wrapping/kem"
	"google.golang.org/protobuf/encoding/protojson"
)

var (
	mode = flag.String("mode", "encrypt", "operation mode: encrypt or decrypt")

	dataToEncrypt = flag.String("dataToEncrypt", "", "data to encrypt")
	aad           = flag.String("aad", "", "with additional data")
	clientData    = flag.String("clientData", "", "JSON to include as clientdata")
	debug         = flag.Bool("debug", false, "verbose output")
	version       = flag.Bool("version", false, "print version")

	key = flag.String("key", "", "Public key to encrypt or private key to decrypt")
	in  = flag.String("in", "", "File to read encrypted data from")
	out = flag.String("out", "", "File to write encrypted data to")

	keyName           = flag.String("keyName", "", "Optional KeyName")
	Commit, Tag, Date string
)

func main() {

	flag.Parse()

	if *version {
		// go build  -ldflags="-s -w -X main.Tag=$(git describe --tags --abbrev=0) -X main.Commit=$(git rev-parse HEAD)" cmd/main.go
		fmt.Printf("Version: %s\n", Tag)
		fmt.Printf("Date: %s\n", Date)
		fmt.Printf("Commit: %s\n", Commit)
		os.Exit(0)
	}

	ctx := context.Background()

	if *mode != "encrypt" && *mode != "decrypt" {
		fmt.Fprintf(os.Stderr, "Error mode must be either encrypt or decrypt\n")
		flag.PrintDefaults()
		os.Exit(1)
	}

	var scheme string
	var uri string
	kmsURI := *key
	if strings.HasPrefix(kmsURI, "file://") || strings.HasPrefix(kmsURI, "gcpkms://") || strings.HasPrefix(kmsURI, "awskms://") {
		s := strings.Split(kmsURI, "://")
		scheme = s[0]
		uri = s[1]
	} else {
		fmt.Fprintf(os.Stderr, "error parsing URL; must be one of file:// or gcpkms:// : %v\n", *key)
		flag.PrintDefaults()
		os.Exit(1)
	}

	var keyBytes []byte
	var err error
	useKMS := false
	switch scheme {
	case "file":
		keyBytes, err = os.ReadFile(uri)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: reading key file %v  \n", err)
			flag.PrintDefaults()
			os.Exit(1)
		}
	case "gcpkms", "awskms":
		useKMS = true
		// todo parse and validate the kms uri://
	default:
		fmt.Fprintf(os.Stderr, "error parsing URL; must be one of file:// or gcpkms:// or awskms:// : got %s\n", scheme)
		flag.PrintDefaults()
		os.Exit(1)
	}

	if *mode == "encrypt" {
		var kr pqcwrap.KEM
		if !useKMS {
			kr, err = kemp.NewKEM(keyBytes, nil)
			if err != nil {
				fmt.Fprintf(os.Stderr, "error: reading KEM wrapper %v  \n", err)
				flag.PrintDefaults()
				os.Exit(1)
			}
		} else {
			switch scheme {
			case "gcpkms":
				// if the keyfilebytes wasn't specified, we need to get the public key via kms apis
				if keyBytes == nil {
					client, err := kms.NewKeyManagementClient(ctx)
					if err != nil {
						fmt.Fprintf(os.Stderr, "go-pqc-wrapping: error creating GCP KMS client %v", err)
						os.Exit(1)
					}
					defer client.Close()
					kr, err = gcpkms.NewKEM(nil, *key, client)
					if err != nil {
						fmt.Fprintf(os.Stderr, "error: reading KEM KMS  wrapper %v  \n", err)
						flag.PrintDefaults()
						os.Exit(1)
					}
				}
			case "awskms://":
				if keyBytes == nil {
					cfg, err := awsconfig.LoadDefaultConfig(context.TODO())
					if err != nil {
						fmt.Fprintf(os.Stderr, "go-pqc-wrapping: error creating AWS KMS config %v", err)
						os.Exit(1)
					}

					client := awskmsclient.NewFromConfig(cfg)

					if err != nil {
						fmt.Fprintf(os.Stderr, "go-pqc-wrapping: error creating AWS KMS client %v", err)
						os.Exit(1)
					}

					kr, err = awskms.NewKEM(nil, *key, client)
					if err != nil {
						fmt.Fprintf(os.Stderr, "go-pqc-wrapping: error creating AWS KEM %v", err)
						os.Exit(1)
					}
				}
			default:
				fmt.Fprintf(os.Stderr, "go-pqc-wrapping: unkonwn kms scheme %s", scheme)
				os.Exit(1)
			}
		}
		wrapper := pqcwrap.NewWrapper()
		_, err = wrapper.SetConfig(ctx, pqcwrap.WithProvider(kr), pqcwrap.WithClientData(*clientData), pqcwrap.WithDebug(*debug))
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error creating wrapper %v\n", err)
			os.Exit(1)
		}

		blobInfo, err := wrapper.Encrypt(ctx, []byte(*dataToEncrypt), wrapping.WithAad([]byte(*aad)))
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error encrypting %v\n", err)
			os.Exit(1)
		}

		b, err := protojson.Marshal(blobInfo)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error marshalling bytes %v\n", err)
			os.Exit(1)
		}

		var prettyJSON bytes.Buffer
		err = json.Indent(&prettyJSON, b, "", "\t")
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error marshalling json %v\n", err)
			os.Exit(1)
		}

		err = os.WriteFile(*out, b, 0666)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error writing encrypted blob %v\n", err)
			os.Exit(1)
		}
		if *debug {
			fmt.Printf("Encrypted Blob: %s\n", prettyJSON.String())
			fmt.Printf("wrote encrypted blob: %s\n", *out)
		}

	} else {

		wrapper := pqcwrap.NewWrapper()

		if !useKMS {
			kr, err := kemp.NewKEM(nil, keyBytes)
			if err != nil {
				fmt.Fprintf(os.Stderr, "error: reading KEM wrapper %v  \n", err)
				flag.PrintDefaults()
				os.Exit(1)
			}
			_, err = wrapper.SetConfig(ctx, pqcwrap.WithProvider(kr), pqcwrap.WithClientData(*clientData), pqcwrap.WithDebug(*debug))
			if err != nil {
				fmt.Fprintf(os.Stderr, "Error creating wrapper %v\n", err)
				os.Exit(1)
			}

		} else {
			var kr pqcwrap.KEM
			switch scheme {
			case "gcpkms":
				if keyBytes == nil {
					client, err := kms.NewKeyManagementClient(ctx)
					if err != nil {
						fmt.Fprintf(os.Stderr, "go-pqc-wrapping: error creating GCP KMS client %v", err)
						os.Exit(1)
					}
					defer client.Close()
					kr, err = gcpkms.NewKEM(nil, *key, client)
					if err != nil {
						fmt.Fprintf(os.Stderr, "error: reading GCP KEM wrapper %v  \n", err)
						flag.PrintDefaults()
						os.Exit(1)
					}
				}
			case "awskms":
				if keyBytes == nil {
					cfg, err := awsconfig.LoadDefaultConfig(context.TODO())
					if err != nil {
						fmt.Fprintf(os.Stderr, "go-pqc-wrapping: error creating AWS KMS client %v", err)
						os.Exit(1)
					}
					client := awskmsclient.NewFromConfig(cfg)
					if err != nil {
						fmt.Fprintf(os.Stderr, "go-pqc-wrapping: error creating GCP KMS client %v", err)
						os.Exit(1)
					}
					kr, err = awskms.NewKEM(nil, *key, client)

					if err != nil {
						fmt.Fprintf(os.Stderr, "error: reading KEM AWS wrapper %v  \n", err)
						flag.PrintDefaults()
						os.Exit(1)
					}
				}
			default:
				fmt.Fprintf(os.Stderr, "go-pqc-wrapping: unkonwn kms scheme %s", scheme)
				os.Exit(1)
			}
			_, err = wrapper.SetConfig(ctx, pqcwrap.WithProvider(kr), pqcwrap.WithClientData(*clientData), pqcwrap.WithDebug(*debug))
			if err != nil {
				fmt.Fprintf(os.Stderr, "Error creating wrapper %v\n", err)
				os.Exit(1)
			}

		}

		b, err := os.ReadFile(*in)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error reading encrypted file %v\n", err)
			os.Exit(1)
		}

		newBlobInfo := &wrapping.BlobInfo{}
		err = protojson.Unmarshal(b, newBlobInfo)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error reading marshalled blob %v\n", err)
			os.Exit(1)
		}

		plaintext, err := wrapper.Decrypt(ctx, newBlobInfo, wrapping.WithAad([]byte(*aad)))
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error decrypting %v\n", err)
			os.Exit(1)
		}
		if *debug {
			fmt.Printf("%s", string(plaintext))
		}

		err = os.WriteFile(*out, plaintext, 0644)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error writing decrypted file %v\n", err)
			os.Exit(1)
		}
	}

}
