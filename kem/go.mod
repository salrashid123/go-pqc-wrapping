module github.com/salrashid123/go-pqc-wrapping/kem

go 1.27

replace github.com/salrashid123/go-pqc-wrapping => ../

require (
	github.com/hashicorp/go-kms-wrapping/v2 v2.0.26
	github.com/salrashid123/go-pqc-wrapping v0.0.75
	github.com/stretchr/testify v1.12.1
	google.golang.org/protobuf v1.36.12
)

require (
	github.com/hashicorp/go-secure-stdlib/parseutil v0.2.0 // indirect
	github.com/hashicorp/go-secure-stdlib/strutil v0.1.2 // indirect
	github.com/hashicorp/go-sockaddr v1.0.7 // indirect
	github.com/hashicorp/go-uuid v1.0.4 // indirect
	github.com/mitchellh/mapstructure v1.5.0 // indirect
	github.com/ryanuber/go-glob v1.0.0 // indirect
	go.yaml.in/yaml/v3 v3.0.6 // indirect
	golang.org/x/crypto v0.60.0 // indirect
)
