// Command pki-nc generates the nameConstraints test PKI used by the X.509
// integration tests of the xray-tls crate.
//
// Go's x509.CreateCertificate cannot build a nameConstraints extension from a
// template, so the DER value is encoded here and attached through
// ExtraExtensions. The output is committed under
// crates/xray-tls/tests/fixtures/pki-nc, so the tests do not depend on Go
// being installed. Regenerate with:
//
//	go run ./crates/xray-tls/tests/pki-nc crates/xray-tls/tests/fixtures/pki-nc
package main

import (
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
	serial int64 = 2000

	notBefore = time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	notAfter  = time.Date(2040, 1, 1, 0, 0, 0, 0, time.UTC)
)

// id-ce-nameConstraints (RFC 5280 §4.2.1.10).
var oidNameConstraints = []int{2, 5, 29, 30}

func nextSerial() *big.Int {
	serial++
	return big.NewInt(serial)
}

// tlv encodes one DER tag-length-value triple with a minimal length.
func tlv(tag byte, content ...[]byte) []byte {
	body := concat(content...)
	out := []byte{tag}
	switch l := len(body); {
	case l < 0x80:
		out = append(out, byte(l))
	case l <= 0xff:
		out = append(out, 0x81, byte(l))
	default:
		out = append(out, 0x82, byte(l>>8), byte(l))
	}
	return append(out, body...)
}

func concat(parts ...[]byte) []byte {
	var out []byte
	for _, part := range parts {
		out = append(out, part...)
	}
	return out
}

func sequence(parts ...[]byte) []byte {
	return tlv(0x30, parts...)
}

// dnsSubtree encodes GeneralSubtree { base dNSName }.
func dnsSubtree(name string) []byte {
	return sequence(tlv(0x82, []byte(name)))
}

// emailSubtree encodes GeneralSubtree { base rfc822Name }.
func emailSubtree(address string) []byte {
	return sequence(tlv(0x81, []byte(address)))
}

// ipSubtree encodes GeneralSubtree { base iPAddress } for a CIDR prefix.
func ipSubtree(cidr string) []byte {
	_, network, err := net.ParseCIDR(cidr)
	if err != nil {
		fatal(err)
	}
	address := network.IP
	mask := network.Mask
	if v4 := address.To4(); v4 != nil {
		address = v4
		mask = mask[len(mask)-4:]
	}
	if len(address) != len(mask) {
		fatal(fmt.Errorf("unexpected constraint length for %s", cidr))
	}
	return sequence(tlv(0x87, address, mask))
}

// ipSubtreeWithMask encodes an iPAddress subtree with an explicit mask, used
// to build the malformed-mask fixture.
func ipSubtreeWithMask(address, mask []byte) []byte {
	return sequence(tlv(0x87, address, mask))
}

// nameConstraints encodes the complete NameConstraints SEQUENCE. A nil list
// leaves that field out; an empty, non-nil list encodes an empty field.
func nameConstraints(permitted, excluded [][]byte) []byte {
	var fields []byte
	if permitted != nil {
		fields = append(fields, tlv(0xa0, permitted...)...)
	}
	if excluded != nil {
		fields = append(fields, tlv(0xa1, excluded...)...)
	}
	return sequence(fields)
}

func nameConstraintsExtension(value []byte) pkix.Extension {
	return pkix.Extension{Id: oidNameConstraints, Critical: true, Value: value}
}

func main() {
	rootKey, err := rsa.GenerateKey(rand.Reader, 2048)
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

	rootTemplate := &x509.Certificate{
		SerialNumber: nextSerial(),
		Subject: pkix.Name{
			CommonName:   "xray-rs NC Test Root CA",
			Organization: []string{"xray-rs"},
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            2,
	}
	root, err := createCertificate(rootTemplate, rootTemplate, &rootKey.PublicKey, rootKey)
	if err != nil {
		fatal(err)
	}

	// A root that carries name constraints: the constraints of a trust
	// anchor apply to the whole chain.
	constrainedRootTemplate := &x509.Certificate{
		SerialNumber: nextSerial(),
		Subject: pkix.Name{
			CommonName:   "xray-rs NC Constrained Root CA",
			Organization: []string{"xray-rs"},
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		ExtraExtensions: []pkix.Extension{
			nameConstraintsExtension(nameConstraints(
				[][]byte{dnsSubtree("constrained.example.com")}, nil)),
		},
	}
	constrainedRoot, err := createCertificate(constrainedRootTemplate, constrainedRootTemplate, &rootKey.PublicKey, rootKey)
	if err != nil {
		fatal(err)
	}

	intermediate := func(cn string, nc []byte) *x509.Certificate {
		template := &x509.Certificate{
			SerialNumber: nextSerial(),
			Subject: pkix.Name{
				CommonName:   cn,
				Organization: []string{"xray-rs"},
			},
			NotBefore:             notBefore,
			NotAfter:              notAfter,
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
			MaxPathLen:            0,
			MaxPathLenZero:        true,
			ExtraExtensions:       []pkix.Extension{nameConstraintsExtension(nc)},
		}
		cert, err := createCertificate(template, root, &intermediateKey.PublicKey, rootKey)
		if err != nil {
			fatal(err)
		}
		return cert
	}

	intermediateRaw := func(cn string, nc []byte) []byte {
		template := &x509.Certificate{
			SerialNumber: nextSerial(),
			Subject: pkix.Name{
				CommonName:   cn,
				Organization: []string{"xray-rs"},
			},
			NotBefore:             notBefore,
			NotAfter:              notAfter,
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
			MaxPathLen:            0,
			MaxPathLenZero:        true,
			ExtraExtensions:       []pkix.Extension{nameConstraintsExtension(nc)},
		}
		der, err := x509.CreateCertificate(rand.Reader, template, root, &intermediateKey.PublicKey, rootKey)
		if err != nil {
			fatal(err)
		}
		return der
	}

	// Permitted DNS and IP subtrees, plus an excluded DNS subtree.
	// "example.net" is present to keep the encoded list below the
	// short-form length boundary of the hand-written DER helpers.
	ncIntermediate := intermediate("xray-rs NC Intermediate CA", nameConstraints(
		[][]byte{
			dnsSubtree("example.com"),
			dnsSubtree("example.net"),
			ipSubtree("192.0.2.0/24"),
		},
		[][]byte{dnsSubtree("bad.example.com")},
	))

	// Leading-period constraint: at least one further label is required.
	ncDotIntermediate := intermediate("xray-rs NC Dot Intermediate CA", nameConstraints(
		[][]byte{dnsSubtree(".example.com")}, nil))

	// A form this crate does not enforce. Critical, so the CA must not be
	// used at all.
	ncUnsupportedIntermediate := intermediate("xray-rs NC Unsupported Intermediate CA",
		nameConstraints([][]byte{emailSubtree("example.com")}, nil))

	// A non-contiguous IP mask. Go refuses to parse either fixture below, so
	// they are only written out for the parser tests.
	ncBadMaskIntermediate := intermediateRaw("xray-rs NC Bad Mask Intermediate CA", nameConstraints(
		[][]byte{ipSubtreeWithMask([]byte{192, 0, 2, 0}, []byte{255, 0, 255, 0})}, nil))

	// An empty permitted list.
	ncEmptyIntermediate := intermediateRaw("xray-rs NC Empty Intermediate CA",
		nameConstraints([][]byte{}, nil))

	leafTemplate := func(cn string, dnsNames []string, ips []net.IP) *x509.Certificate {
		return &x509.Certificate{
			SerialNumber: nextSerial(),
			Subject: pkix.Name{
				CommonName:   cn,
				Organization: []string{"xray-rs"},
			},
			NotBefore:             notBefore,
			NotAfter:              notAfter,
			KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			BasicConstraintsValid: true,
			DNSNames:              dnsNames,
			IPAddresses:           ips,
		}
	}

	leaf := func(cn string, dnsNames []string, ips []net.IP, parent *x509.Certificate, signer any) *x509.Certificate {
		cert, err := createCertificate(leafTemplate(cn, dnsNames, ips), parent, &leafKey.PublicKey, signer)
		if err != nil {
			fatal(err)
		}
		return cert
	}

	files := map[string]*x509.Certificate{
		"nc-root.pem":                     root,
		"nc-root-constrained.pem":         constrainedRoot,
		"nc-intermediate.pem":             ncIntermediate,
		"nc-intermediate-dot.pem":         ncDotIntermediate,
		"nc-intermediate-unsupported.pem": ncUnsupportedIntermediate,

		"nc-leaf-allowed.pem": leaf("allowed.example.com", []string{"allowed.example.com"},
			[]net.IP{net.ParseIP("192.0.2.5")}, ncIntermediate, intermediateKey),
		"nc-leaf-dns-outside.pem":  leaf("outside.test", []string{"outside.test"}, nil, ncIntermediate, intermediateKey),
		"nc-leaf-dns-excluded.pem": leaf("bad.example.com", []string{"bad.example.com"}, nil, ncIntermediate, intermediateKey),
		"nc-leaf-ip-outside.pem":   leaf("198.51.100.5", nil, []net.IP{net.ParseIP("198.51.100.5")}, ncIntermediate, intermediateKey),

		"nc-leaf-dot-sub.pem":  leaf("a.example.com", []string{"a.example.com"}, nil, ncDotIntermediate, intermediateKey),
		"nc-leaf-dot-bare.pem": leaf("example.com", []string{"example.com"}, nil, ncDotIntermediate, intermediateKey),
		"nc-leaf-dot-deep.pem": leaf("a.b.example.com", []string{"a.b.example.com"}, nil, ncDotIntermediate, intermediateKey),

		"nc-leaf-unsupported.pem": leaf("host.example.com", []string{"host.example.com"}, nil, ncUnsupportedIntermediate, intermediateKey),

		"nc-leaf-root-in.pem":  leaf("host.constrained.example.com", []string{"host.constrained.example.com"}, nil, constrainedRoot, rootKey),
		"nc-leaf-root-out.pem": leaf("host.example.com", []string{"host.example.com"}, nil, constrainedRoot, rootKey),
	}
	// Go refuses to parse a certificate with a malformed nameConstraints
	// extension, so these two are written as raw DER.
	rawFiles := map[string][]byte{
		"nc-intermediate-bad-mask.pem": ncBadMaskIntermediate,
		"nc-intermediate-empty.pem":    ncEmptyIntermediate,
	}

	directory := "."
	if len(os.Args) > 1 {
		directory = os.Args[1]
	}
	if err := os.MkdirAll(directory, 0o755); err != nil {
		fatal(err)
	}

	for name, cert := range files {
		if err := writePEM(directory+"/"+name, "CERTIFICATE", cert.Raw); err != nil {
			fatal(err)
		}
	}
	for name, der := range rawFiles {
		if err := writePEM(directory+"/"+name, "CERTIFICATE", der); err != nil {
			fatal(err)
		}
	}

	fmt.Fprintf(os.Stderr, "generated %d certificates in %s\n", len(files)+len(rawFiles), directory)
}

// createCertificate signs template and returns the parsed result.
func createCertificate(template, parent *x509.Certificate, publicKey, signer any) (*x509.Certificate, error) {
	der, err := x509.CreateCertificate(rand.Reader, template, parent, publicKey, signer)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

func writePEM(path, blockType string, der []byte) error {
	file, err := os.Create(path)
	if err != nil {
		return err
	}
	defer file.Close()
	return pem.Encode(file, &pem.Block{Type: blockType, Bytes: der})
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "error:", err)
	os.Exit(1)
}
