package pkcs11pool

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/miekg/pkcs11"
)

// importTestCertificate puts a self-signed certificate on the token as a
// CKO_CERTIFICATE object and returns its DER, so a test can compare what comes
// back out byte for byte.
func importTestCertificate(t *testing.T, pool *Pool, label string, id []byte, cn string) []byte {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}

	session, err := pool.Acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Release(session)

	attrs := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_CERTIFICATE),
		pkcs11.NewAttribute(pkcs11.CKA_CERTIFICATE_TYPE, pkcs11.CKC_X_509),
		pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, label),
		pkcs11.NewAttribute(pkcs11.CKA_ID, id),
		pkcs11.NewAttribute(pkcs11.CKA_SUBJECT, parsed.RawSubject),
		pkcs11.NewAttribute(pkcs11.CKA_VALUE, der),
	}
	if _, err := pool.Ctx().CreateObject(session, attrs); err != nil {
		t.Fatalf("CreateObject (certificate): %v", err)
	}
	return der
}

func TestGetCertificate(t *testing.T) {
	cfg := testConfig(t)
	pool, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer pool.Close()

	signerDER := importTestCertificate(t, pool, "signer-cert", []byte{0x01, 0x02}, "signer")

	t.Run("by label", func(t *testing.T) {
		cert, err := pool.GetCertificate(context.Background(), KeyByLabel("signer-cert"))
		if err != nil {
			t.Fatalf("GetCertificate: %v", err)
		}
		if cert.Subject.CommonName != "signer" {
			t.Errorf("CommonName = %q, want %q", cert.Subject.CommonName, "signer")
		}
		// CKA_VALUE must come back untouched: a signer embeds these bytes.
		if string(cert.Raw) != string(signerDER) {
			t.Error("the DER read back differs from the DER written")
		}
	})

	t.Run("by id", func(t *testing.T) {
		cert, err := pool.GetCertificate(context.Background(), KeyByID([]byte{0x01, 0x02}))
		if err != nil {
			t.Fatalf("GetCertificate: %v", err)
		}
		if cert.Subject.CommonName != "signer" {
			t.Errorf("CommonName = %q, want %q", cert.Subject.CommonName, "signer")
		}
	})

	t.Run("missing label is an error", func(t *testing.T) {
		if _, err := pool.GetCertificate(context.Background(), KeyByLabel("no-such-cert")); err == nil {
			t.Error("expected an error for a label no certificate carries")
		}
	})

	t.Run("a second certificate does not change the first lookup", func(t *testing.T) {
		importTestCertificate(t, pool, "other-cert", []byte{0x03, 0x04}, "other")

		cert, err := pool.GetCertificate(context.Background(), KeyByLabel("signer-cert"))
		if err != nil {
			t.Fatalf("GetCertificate: %v", err)
		}
		if cert.Subject.CommonName != "signer" {
			t.Errorf("CommonName = %q, want %q", cert.Subject.CommonName, "signer")
		}
	})

	t.Run("an ambiguous selector is refused", func(t *testing.T) {
		// Two certificates are on the token by now, so the empty selector
		// matches both. Returning either one would be a guess.
		if _, err := pool.GetCertificate(context.Background(), KeySelector{}); err == nil {
			t.Error("expected an error for a selector matching more than one certificate")
		}
	})

	t.Run("label and ID are ANDed, not alternatives", func(t *testing.T) {
		importTestCertificate(t, pool, "pair-a", []byte{0x11}, "pair-a")
		importTestCertificate(t, pool, "pair-b", []byte{0x12}, "pair-b")

		// The matching pair resolves to exactly that certificate.
		cert, err := pool.GetCertificate(context.Background(), KeyByLabelAndID("pair-a", []byte{0x11}))
		if err != nil {
			t.Fatalf("GetCertificate: %v", err)
		}
		if cert.Subject.CommonName != "pair-a" {
			t.Errorf("CommonName = %q, want %q", cert.Subject.CommonName, "pair-a")
		}

		// One label, the other certificate's ID: nothing carries both, so
		// this must find nothing. Were the conditions ORed it would return
		// one of them, which is the bug this guards.
		if _, err := pool.GetCertificate(context.Background(), KeyByLabelAndID("pair-a", []byte{0x12})); err == nil {
			t.Error("a label and ID belonging to different certificates matched something")
		}
	})

	t.Run("duplicate labels are refused", func(t *testing.T) {
		importTestCertificate(t, pool, "dupe-cert", []byte{0x05}, "dupe-a")
		importTestCertificate(t, pool, "dupe-cert", []byte{0x06}, "dupe-b")

		if _, err := pool.GetCertificate(context.Background(), KeyByLabel("dupe-cert")); err == nil {
			t.Error("expected an error when two certificates share a label")
		}
	})
}
