package cryptoutil

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
)

// selfSignedCertAndKey is generateSelfSignedCert, but it also hands back the
// signing key. A test needs the key to sign a payload of its own: verifying a
// certificate's own Signature field only ever exercises the DER path, which is
// how the raw r||s bug went unnoticed.
func selfSignedCertAndKey(t *testing.T, curve elliptic.Curve) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "xmldsig test"},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

// TestCheckSignatureXMLDSIGRawECDSA feeds CheckSignatureXMLDSIG the signature
// encoding XML-DSIG actually puts on the wire: the bare concatenation r||s,
// each component zero-padded to the curve's field size (RFC 4050 section 3.3,
// XMLDSIG 1.1 section 6.4.3).
func TestCheckSignatureXMLDSIGRawECDSA(t *testing.T) {
	tests := []struct {
		name  string
		curve elliptic.Curve
		uri   string
		hash  crypto.Hash
	}{
		{"P-256 with SHA-256", elliptic.P256(), "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256", crypto.SHA256},
		{"P-384 with SHA-384", elliptic.P384(), "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384", crypto.SHA384},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ext := New() // no extension verifiers: this exercises the standard path alone
			cert, key := selfSignedCertAndKey(t, tc.curve)

			signed := []byte(`<SignedInfo>the bytes an XML-DSIG signature covers</SignedInfo>`)
			h := tc.hash.New()
			h.Write(signed)
			digest := h.Sum(nil)

			der, err := ecdsa.SignASN1(rand.Reader, key, digest)
			if err != nil {
				t.Fatal(err)
			}

			size := (tc.curve.Params().BitSize + 7) / 8
			raw, err := ECDSAASN1ToRaw(der, size)
			if err != nil {
				t.Fatal(err)
			}
			if len(raw) != 2*size {
				t.Fatalf("raw signature is %d bytes, want %d", len(raw), 2*size)
			}

			t.Run("raw r||s verifies", func(t *testing.T) {
				if err := ext.CheckSignatureXMLDSIG(cert, tc.uri, signed, raw); err != nil {
					t.Errorf("XML-DSIG raw signature rejected: %v", err)
				}
			})

			t.Run("DER still verifies", func(t *testing.T) {
				// Callers pass DER here today, a certificate's own Signature
				// among them, and must keep working.
				if err := ext.CheckSignatureXMLDSIG(cert, tc.uri, signed, der); err != nil {
					t.Errorf("DER signature rejected: %v", err)
				}
			})

			t.Run("tampered r is refused", func(t *testing.T) {
				bad := append([]byte(nil), raw...)
				bad[0] ^= 0x01
				if err := ext.CheckSignatureXMLDSIG(cert, tc.uri, signed, bad); err == nil {
					t.Error("a raw signature with a flipped bit in r was accepted")
				}
			})

			t.Run("tampered s is refused", func(t *testing.T) {
				bad := append([]byte(nil), raw...)
				bad[len(bad)-1] ^= 0x01
				if err := ext.CheckSignatureXMLDSIG(cert, tc.uri, signed, bad); err == nil {
					t.Error("a raw signature with a flipped bit in s was accepted")
				}
			})

			t.Run("different payload is refused", func(t *testing.T) {
				other := []byte(`<SignedInfo>different bytes entirely</SignedInfo>`)
				if err := ext.CheckSignatureXMLDSIG(cert, tc.uri, other, raw); err == nil {
					t.Error("a signature over different bytes was accepted")
				}
			})

			t.Run("another key's signature is refused", func(t *testing.T) {
				otherCert, _ := selfSignedCertAndKey(t, tc.curve)
				if err := ext.CheckSignatureXMLDSIG(otherCert, tc.uri, signed, raw); err == nil {
					t.Error("a signature was accepted under an unrelated certificate")
				}
			})
		})
	}
}

// TestXMLDSIGSignatureForms covers the branches that decide whether a
// signature value is even a candidate for raw-to-DER conversion. Each one
// must leave the value untouched: converting a signature that is not raw
// r||s for this certificate's curve would corrupt it.
func TestXMLDSIGSignatureForms(t *testing.T) {
	ecCert, _ := selfSignedCertAndKey(t, elliptic.P256())
	rsaCert := selfSignedRSACert(t)

	// 64 bytes: the raw form for P-256, and the length that triggers
	// conversion when the certificate actually holds a P-256 key.
	raw := make([]byte, 64)
	for i := range raw {
		raw[i] = byte(i + 1)
	}

	tests := []struct {
		name  string
		cert  *x509.Certificate
		algo  x509.SignatureAlgorithm
		sig   []byte
		forms int
	}{
		{"RSA algorithm is left alone", rsaCert, x509.SHA256WithRSA, raw, 1},
		{"ECDSA algorithm on an RSA certificate", rsaCert, x509.ECDSAWithSHA256, raw, 1},
		{"a length that is not 2x the field size", ecCert, x509.ECDSAWithSHA256, raw[:32], 1},
		{"raw r||s for this curve", ecCert, x509.ECDSAWithSHA256, raw, 2},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			forms := xmldsigSignatureForms(tc.cert, tc.algo, tc.sig)
			if len(forms) != tc.forms {
				t.Fatalf("got %d candidate forms, want %d", len(forms), tc.forms)
			}
			// The original value is always offered, and always unchanged.
			last := forms[len(forms)-1]
			if string(last) != string(tc.sig) {
				t.Error("the signature as given was not offered unchanged")
			}
			if tc.forms == 2 {
				// The converted form comes first and must parse as DER.
				var parsed struct{ R, S *big.Int }
				if _, err := asn1.Unmarshal(forms[0], &parsed); err != nil {
					t.Errorf("the converted form is not DER: %v", err)
				}
			}
		})
	}
}

func selfSignedRSACert(t *testing.T) *x509.Certificate {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "rsa xmldsig test"},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}
