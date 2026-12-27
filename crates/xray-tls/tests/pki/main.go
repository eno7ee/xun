// Command pki generates the test certificate chain used by the X.509
// integration tests of the xray-tls crate.
//
// The output is a directory of PEM files that is committed under
// crates/xray-tls/tests/fixtures/pki, so the tests do not depend on Go being
// installed. Regenerate it with:
//
//	go run ./crates/xray-tls/tests/pki crates/xray-tls/tests/fixtures/pki
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"time"
)

var (
	serial int64 = 1000

	notBefore = time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	notAfter  = time.Date(2040, 1, 1, 0, 0, 0, 0, time.UTC)

	expiredNotBefore = time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	expiredNotAfter  = time.Date(2021, 1, 1, 0, 0, 0, 0, time.UTC)
)

func nextSerial() *big.Int {
	serial++
	return big.NewInt(serial)
}

type authority struct {
	cert *x509.Certificate
	key  any
}

func main() {
	rootKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		fatal(err)
	}
	otherRootKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		fatal(err)
	}
	intermediateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		fatal(err)
	}
	leafKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		fatal(err)
	}
	directKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		fatal(err)
	}
	expiredKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		fatal(err)
	}
	clientAuthKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		fatal(err)
	}
	cnOnlyKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		fatal(err)
	}
	wildcardKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		fatal(err)
	}
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		fatal(err)
	}

	// Root: a self-signed CA.
	rootTemplate := &x509.Certificate{
		SerialNumber: nextSerial(),
		Subject: pkix.Name{
			CommonName:   "xray-rs Test Root CA",
			Organization: []string{"xray-rs"},
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, &rootKey.PublicKey, rootKey)
	if err != nil {
		fatal(err)
	}
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		fatal(err)
	}
	rootAuthority := &authority{cert: root, key: rootKey}

	// A second, unrelated root: used to check that a chain to an unknown
	// anchor is rejected.
	otherRootTemplate := &x509.Certificate{
		SerialNumber: nextSerial(),
		Subject: pkix.Name{
			CommonName:   "xray-rs Other Root CA",
			Organization: []string{"xray-rs"},
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	otherRootDER, err := x509.CreateCertificate(rand.Reader, otherRootTemplate, otherRootTemplate, &otherRootKey.PublicKey, otherRootKey)
	if err != nil {
		fatal(err)
	}
	otherRoot, err := x509.ParseCertificate(otherRootDER)
	if err != nil {
		fatal(err)
	}

	// Intermediate CA, signed by the root.
	intermediateTemplate := &x509.Certificate{
		SerialNumber: nextSerial(),
		Subject: pkix.Name{
			CommonName:   "xray-rs Test Intermediate CA",
			Organization: []string{"xray-rs"},
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
	}
	intermediateDER, err := x509.CreateCertificate(rand.Reader, intermediateTemplate, root, &intermediateKey.PublicKey, rootKey)
	if err != nil {
		fatal(err)
	}
	intermediate, err := x509.ParseCertificate(intermediateDER)
	if err != nil {
		fatal(err)
	}
	intermediateAuthority := &authority{cert: intermediate, key: intermediateKey}

	// Leaf certificates.
	leafTemplate := &x509.Certificate{
		SerialNumber: nextSerial(),
		Subject: pkix.Name{
			CommonName:   "test.example.com",
			Organization: []string{"xray-rs"},
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"test.example.com"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, intermediate, &leafKey.PublicKey, intermediateKey)
	if err != nil {
		fatal(err)
	}

	// Leaf issued directly by the root.
	directTemplate := &x509.Certificate{
		SerialNumber: nextSerial(),
		Subject: pkix.Name{
			CommonName:   "direct.example.com",
			Organization: []string{"xray-rs"},
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"direct.example.com"},
	}
	directDER, err := x509.CreateCertificate(rand.Reader, directTemplate, root, &directKey.PublicKey, rootKey)
	if err != nil {
		fatal(err)
	}

	// Expired leaf.
	expiredTemplate := &x509.Certificate{
		SerialNumber: nextSerial(),
		Subject: pkix.Name{
			CommonName:   "expired.example.com",
			Organization: []string{"xray-rs"},
		},
		NotBefore:             expiredNotBefore,
		NotAfter:              expiredNotAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"expired.example.com"},
	}
	expiredDER, err := x509.CreateCertificate(rand.Reader, expiredTemplate, intermediate, &expiredKey.PublicKey, intermediateKey)
	if err != nil {
		fatal(err)
	}

	// Leaf restricted to the client-auth usage.
	clientAuthTemplate := &x509.Certificate{
		SerialNumber: nextSerial(),
		Subject: pkix.Name{
			CommonName:   "client-auth.example.com",
			Organization: []string{"xray-rs"},
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"client-auth.example.com"},
	}
	clientAuthDER, err := x509.CreateCertificate(rand.Reader, clientAuthTemplate, intermediate, &clientAuthKey.PublicKey, intermediateKey)
	if err != nil {
		fatal(err)
	}

	// Leaf without a subjectAltName: the Common Name must not be used.
	cnOnlyTemplate := &x509.Certificate{
		SerialNumber: nextSerial(),
		Subject: pkix.Name{
			CommonName:   "cn-only.example.com",
			Organization: []string{"xray-rs"},
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	cnOnlyDER, err := x509.CreateCertificate(rand.Reader, cnOnlyTemplate, intermediate, &cnOnlyKey.PublicKey, intermediateKey)
	if err != nil {
		fatal(err)
	}

	// Leaf with a wildcard subjectAltName.
	wildcardTemplate := &x509.Certificate{
		SerialNumber: nextSerial(),
		Subject: pkix.Name{
			CommonName:   "wildcard.example.com",
			Organization: []string{"xray-rs"},
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"*.example.com"},
	}
	wildcardDER, err := x509.CreateCertificate(rand.Reader, wildcardTemplate, intermediate, &wildcardKey.PublicKey, intermediateKey)
	if err != nil {
		fatal(err)
	}

	// Leaf signed with ECDSA P-256.
	ecdsaTemplate := &x509.Certificate{
		SerialNumber: nextSerial(),
		Subject: pkix.Name{
			CommonName:   "ecdsa.example.com",
			Organization: []string{"xray-rs"},
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"ecdsa.example.com"},
	}
	ecdsaDER, err := x509.CreateCertificate(rand.Reader, ecdsaTemplate, intermediate, &ecdsaKey.PublicKey, intermediateKey)
	if err != nil {
		fatal(err)
	}

	// A leaf signed by the unrelated root.
	untrustedTemplate := &x509.Certificate{
		SerialNumber: nextSerial(),
		Subject: pkix.Name{
			CommonName:   "untrusted.example.com",
			Organization: []string{"xray-rs"},
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"untrusted.example.com"},
	}
	untrustedDER, err := x509.CreateCertificate(rand.Reader, untrustedTemplate, otherRoot, &leafKey.PublicKey, otherRootKey)
	if err != nil {
		fatal(err)
	}

	certificates := [][]byte{
		rootDER,
		otherRootDER,
		intermediateDER,
		leafDER,
		directDER,
		expiredDER,
		clientAuthDER,
		cnOnlyDER,
		wildcardDER,
		ecdsaDER,
		untrustedDER,
	}

	directory := "."
	if len(os.Args) > 1 {
		directory = os.Args[1]
	}
	if err := os.MkdirAll(directory, 0o755); err != nil {
		fatal(err)
	}

	files := map[string][]byte{
		"root-ca.pem":          rootDER,
		"other-root-ca.pem":    otherRootDER,
		"intermediate-ca.pem":  intermediateDER,
		"leaf.pem":             leafDER,
		"leaf-direct.pem":      directDER,
		"leaf-expired.pem":     expiredDER,
		"leaf-client-auth.pem": clientAuthDER,
		"leaf-cn-only.pem":     cnOnlyDER,
		"leaf-wildcard.pem":    wildcardDER,
		"leaf-ecdsa.pem":       ecdsaDER,
		"leaf-untrusted.pem":   untrustedDER,
	}
	for name, der := range files {
		path := directory + "/" + name
		file, err := os.Create(path)
		if err != nil {
			fatal(err)
		}
		if err := pem.Encode(file, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
			fatal(err)
		}
		if err := file.Close(); err != nil {
			fatal(err)
		}
	}

	// The bundle holds every certificate, for the trust store tests.
	bundle, err := os.Create(directory + "/bundle.pem")
	if err != nil {
		fatal(err)
	}
	for _, der := range certificates {
		if err := pem.Encode(bundle, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
			fatal(err)
		}
	}
	if err := bundle.Close(); err != nil {
		fatal(err)
	}

	// The private keys of the leaf certificates, for the tests that run a
	// TLS server.
	keys := map[string]any{
		"leaf-key.pem":        leafKey,
		"leaf-direct-key.pem": directKey,
		"leaf-ecdsa-key.pem":  ecdsaKey,
	}
	for name, key := range keys {
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			fatal(err)
		}
		path := directory + "/" + name
		file, err := os.Create(path)
		if err != nil {
			fatal(err)
		}
		if err := pem.Encode(file, &pem.Block{Type: "PRIVATE KEY", Bytes: der}); err != nil {
			fatal(err)
		}
		if err := file.Close(); err != nil {
			fatal(err)
		}
	}

	_ = rootAuthority
	_ = intermediateAuthority
	fmt.Fprintf(os.Stderr, "generated %d certificates in %s\n", len(certificates), directory)
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "error:", err)
	os.Exit(1)
}
