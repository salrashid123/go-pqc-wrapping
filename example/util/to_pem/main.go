package main

import (
	"crypto/mlkem"
	"flag"
	"fmt"
	"os"

	pqcwrap "github.com/salrashid123/go-pqc-wrapping"
)

const ()

var (
	private = flag.String("private", "/tmp/private.pem", "PrivateKey")
	public  = flag.String("public", "/tmp/public.pem", "PublicKey")
)

var ()

func main() {
	flag.Parse()

	// generate key
	nk, err := mlkem.GenerateKey768()
	if err != nil {
		fmt.Printf("error creating  key %v", err)
		os.Exit(1)
	}

	// encode public key
	pk, err := pqcwrap.GetPrivateKeyInfoPEMFromDecapsulationKey(nk.Bytes(), pqcwrap.MLKEM768_OID)
	if err != nil {
		fmt.Printf("error getting private key PEM %v", err)
		os.Exit(1)
	}

	fmt.Printf("Private KeyPEM  \n%s", string(pk))

	err = os.WriteFile(*private, pk, 0666)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error writing private key to file %v\n", err)
		os.Exit(1)
	}

	puk, err := pqcwrap.GetSubjectPublicKeyInfoPEMFromEncapsulationKey(nk.EncapsulationKey().Bytes(), pqcwrap.MLKEM768_OID)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error creating public keyPEM %v\n", err)
		os.Exit(1)
	}
	err = os.WriteFile(*public, puk, 0666)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error writing public key to file %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("Publick Key PEM  \n%s", string(puk))
}
