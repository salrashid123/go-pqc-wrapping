package main

import (
	"crypto/mlkem"
	"encoding/base64"
	"flag"
	"fmt"
	"os"

	pqcwrap "github.com/salrashid123/go-pqc-wrapping"
)

const ()

var (
	publicKey  = flag.String("publicKey", "certs/pub-ml-kem-768-bare-seed.pem", "PublicKey")
	privateKey = flag.String("privateKey", "certs/priv-ml-kem-768-bare-seed.pem", "PrivateKey")
)

const ()

func main() {
	flag.Parse()

	pubPEMBytes, err := os.ReadFile(*publicKey)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error reading public key %v\n", err)
		os.Exit(1)
	}

	k, oid, err := pqcwrap.GetEncapsulationKeyFromSubjectPublicKeyInfoPEM(pubPEMBytes)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error parsing public key %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("detected OID %s\n", oid)

	var kemSharedSecret []byte
	var kemCipherText []byte
	if oid.Equal(pqcwrap.MLKEM768_OID) {
		ek, err := mlkem.NewEncapsulationKey768(k)
		if err != nil {
			fmt.Printf("error creating encapsulation key %v", err)
			os.Exit(1)
		}
		kemSharedSecret, kemCipherText = ek.Encapsulate()
	} else if oid.Equal(pqcwrap.MLKEM1024_OID) {
		ek, err := mlkem.NewEncapsulationKey1024(k)
		if err != nil {
			fmt.Printf("error creating encapsulation key %v", err)
			os.Exit(1)
		}
		kemSharedSecret, kemCipherText = ek.Encapsulate()
	} else {
		fmt.Printf("error unsupported algorithm %s", oid)
		os.Exit(1)
	}

	fmt.Printf("SharedSecret %s\n", base64.StdEncoding.EncodeToString(kemSharedSecret))
	fmt.Println()
	fmt.Println()
	fmt.Printf("kemCipherText %s\n", base64.StdEncoding.EncodeToString(kemCipherText))

	// ////  DECRYPT

	privPEMBytes, err := os.ReadFile(*privateKey)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error reading public key %v\n", err)
		os.Exit(1)
	}

	dk, doid, err := pqcwrap.GetDecapsulationKeyFromPrivateKeyInfoPEM(privPEMBytes)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error parsing private key key %v\n", err)
		os.Exit(1)
	}

	var sharedKey []byte
	if doid.Equal(pqcwrap.MLKEM768_OID) {
		dk, err := mlkem.NewDecapsulationKey768(dk)
		if err != nil {
			fmt.Printf("error creating decapsulation key %v", err)
			os.Exit(1)
		}
		sharedKey, err = dk.Decapsulate(kemCipherText)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error decapsulating%v\n", err)
			os.Exit(1)
		}

	} else if doid.Equal(pqcwrap.MLKEM1024_OID) {
		dk, err := mlkem.NewDecapsulationKey1024(dk)
		if err != nil {
			fmt.Printf("error creating decapsulation key %v", err)
			os.Exit(1)
		}
		sharedKey, err = dk.Decapsulate(kemCipherText)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error decapsulating%v\n", err)
			os.Exit(1)
		}

	} else {
		fmt.Printf("error unsupported algorithm %s", doid)
		os.Exit(1)
	}
	fmt.Println()
	fmt.Printf("Decapsulated SharedSecret %s\n", base64.StdEncoding.EncodeToString(sharedKey))

}
