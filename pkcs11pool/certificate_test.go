package pkcs11pool

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"strings"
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

// importCertificateWithPublicKey puts a self-signed certificate on the token
// carrying the given public key and CKA_ID, signed by signerKey. Separating
// the certified key from the signing key is what lets a test build a
// certificate that does NOT belong to the token key it is filed under.
func importCertificateWithPublicKey(t *testing.T, pool *Pool, label string, id []byte, cn string, pub any, signer crypto.Signer) {
	t.Helper()

	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, signer)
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

	if _, err := pool.Ctx().CreateObject(session, []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_CERTIFICATE),
		pkcs11.NewAttribute(pkcs11.CKA_CERTIFICATE_TYPE, pkcs11.CKC_X_509),
		pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, label),
		pkcs11.NewAttribute(pkcs11.CKA_ID, id),
		pkcs11.NewAttribute(pkcs11.CKA_SUBJECT, parsed.RawSubject),
		pkcs11.NewAttribute(pkcs11.CKA_VALUE, der),
	}); err != nil {
		t.Fatalf("CreateObject (certificate): %v", err)
	}
}

func TestGetCertificateForKey(t *testing.T) {
	cfg := testConfig(t)
	pool, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer pool.Close()

	ctx := context.Background()

	// A real key pair on the token. GenerateECKey sets CKA_ID to the kid on
	// both halves, which is the binding GetCertificateForKey follows.
	kid, _, err := pool.GenerateECKey(ctx, "P-256")
	if err != nil {
		t.Fatalf("GenerateECKey: %v", err)
	}
	keyID := []byte(kid)

	tokenSigner, err := NewSigner(pool, KeyByID(keyID))
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}

	t.Run("the key's own certificate is returned", func(t *testing.T) {
		importCertificateWithPublicKey(t, pool, "matching-cert", keyID, "matching",
			tokenSigner.Public(), tokenSigner)

		cert, err := pool.GetCertificateForKey(ctx, KeyByLabel("matching-cert"))
		if err != nil {
			t.Fatalf("GetCertificateForKey: %v", err)
		}
		if cert.Subject.CommonName != "matching" {
			t.Errorf("CommonName = %q, want %q", cert.Subject.CommonName, "matching")
		}
	})

	t.Run("a certificate for a different key is refused", func(t *testing.T) {
		// Filed under the token key's CKA_ID, but certifying an entirely
		// different key. This is the case that produces signatures nobody can
		// verify, and the one a caller cannot notice on its own.
		other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		importCertificateWithPublicKey(t, pool, "foreign-cert", keyID, "foreign",
			&other.PublicKey, other)

		_, err = pool.GetCertificateForKey(ctx, KeyByLabel("foreign-cert"))
		if err == nil {
			t.Fatal("a certificate certifying a different key was accepted")
		}
		if !strings.Contains(err.Error(), "public keys differ") {
			t.Errorf("error does not name the mismatch: %v", err)
		}

		// GetCertificate, which makes no such promise, still returns it.
		if _, err := pool.GetCertificate(ctx, KeyByLabel("foreign-cert")); err != nil {
			t.Errorf("GetCertificate should still return it unchecked: %v", err)
		}
	})

	t.Run("a certificate whose CKA_ID matches no key is refused", func(t *testing.T) {
		other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		importCertificateWithPublicKey(t, pool, "orphan-cert", []byte("no-such-key-id"), "orphan",
			&other.PublicKey, other)

		// The check cannot be made, so it must refuse rather than pass it
		// through unchecked.
		if _, err := pool.GetCertificateForKey(ctx, KeyByLabel("orphan-cert")); err == nil {
			t.Error("a certificate whose key is not on the token was accepted")
		}
	})
}

func TestGetCertificateFor(t *testing.T) {
	cfg := testConfig(t)
	pool, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer pool.Close()

	ctx := context.Background()

	kid, _, err := pool.GenerateECKey(ctx, "P-256")
	if err != nil {
		t.Fatalf("GenerateECKey: %v", err)
	}
	tokenSigner, err := NewSigner(pool, KeyByID([]byte(kid)))
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}

	stranger, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("a certificate over the signing key is returned", func(t *testing.T) {
		importCertificateWithPublicKey(t, pool, "signs-with-this", []byte(kid), "signs-with-this",
			tokenSigner.Public(), tokenSigner)

		cert, err := pool.GetCertificateFor(ctx, KeyByLabel("signs-with-this"), tokenSigner.Public())
		if err != nil {
			t.Fatalf("GetCertificateFor: %v", err)
		}
		if cert.Subject.CommonName != "signs-with-this" {
			t.Errorf("CommonName = %q, want %q", cert.Subject.CommonName, "signs-with-this")
		}
	})

	t.Run("a certificate over another key is refused", func(t *testing.T) {
		if _, err := pool.GetCertificateFor(ctx, KeyByLabel("signs-with-this"), &stranger.PublicKey); err == nil {
			t.Error("a certificate that does not certify the given key was accepted")
		}
	})

	t.Run("no key to compare against is refused", func(t *testing.T) {
		if _, err := pool.GetCertificateFor(ctx, KeyByLabel("signs-with-this"), nil); err == nil {
			t.Error("a nil public key was accepted as a comparison")
		}
	})

	// A typed nil is not == nil: the interface carries a type, so it slips
	// past a plain nil check and reaches Equal, which asserts it to its own
	// concrete type successfully and then reads a field through the nil
	// pointer. Refusing is the documented behavior; panicking in a
	// verification path is not.
	t.Run("a typed-nil key is refused, not panicked on", func(t *testing.T) {
		var nilEC *ecdsa.PublicKey
		var nilRSA *rsa.PublicKey

		for _, tc := range []struct {
			name string
			key  crypto.PublicKey
		}{
			{"ecdsa", nilEC},
			{"rsa", nilRSA},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if tc.key == nil {
					t.Fatal("the test is not exercising a typed nil")
				}
				if _, err := pool.GetCertificateFor(ctx, KeyByLabel("signs-with-this"), tc.key); err == nil {
					t.Error("a typed-nil public key was accepted as a comparison")
				}
			})
		}
	})

	// The reason this form exists: a token that exposes no CKO_PUBLIC_KEY
	// object for its signing key, as a YubiHSM does. There is no key object
	// under this certificate's CKA_ID at all, so GetCertificateForKey cannot
	// answer - but the certificate is still perfectly good, and the caller
	// holding the key can say so.
	t.Run("no public key object on the token is still checkable", func(t *testing.T) {
		importCertificateWithPublicKey(t, pool, "no-key-object", []byte("id-with-no-key-object"), "no-key-object",
			&stranger.PublicKey, stranger)

		if _, err := pool.GetCertificateForKey(ctx, KeyByLabel("no-key-object")); err == nil {
			t.Error("GetCertificateForKey should refuse when no key object carries the CKA_ID")
		}

		cert, err := pool.GetCertificateFor(ctx, KeyByLabel("no-key-object"), &stranger.PublicKey)
		if err != nil {
			t.Fatalf("GetCertificateFor needs no key object on the token: %v", err)
		}
		if cert.Subject.CommonName != "no-key-object" {
			t.Errorf("CommonName = %q, want %q", cert.Subject.CommonName, "no-key-object")
		}
	})
}

// TestFindCertificateEmptySelector covers the case a count-the-matches check
// cannot: a token holding exactly one certificate. "There is only one" is not
// an answer to "which certificate", and code that worked only because the
// token held one would start failing when a second arrived.
func TestFindCertificateEmptySelector(t *testing.T) {
	cfg := testConfig(t)
	pool, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer pool.Close()

	importTestCertificate(t, pool, "the-only-cert", []byte{0x01}, "the only one")

	// It is genuinely there, by its label.
	if _, err := pool.GetCertificate(context.Background(), KeyByLabel("the-only-cert")); err != nil {
		t.Fatalf("the certificate should be found by label: %v", err)
	}

	for _, sel := range []struct {
		name string
		sel  KeySelector
	}{
		{"zero value", KeySelector{}},
		{"empty label", KeyByLabel("")},
		{"nil id", KeyByID(nil)},
	} {
		t.Run(sel.name, func(t *testing.T) {
			if _, err := pool.GetCertificate(context.Background(), sel.sel); err == nil {
				t.Error("an unset selector chose a certificate")
			}
		})
	}
}
