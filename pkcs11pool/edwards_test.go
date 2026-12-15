package pkcs11pool

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/asn1"
	"testing"

	"github.com/miekg/pkcs11"
)

// CKM_EC_EDWARDS_KEY_PAIR_GEN, PKCS#11 v3.0 table 36. Test-only: the package
// itself never generates keys.
const ckmECEdwardsKeyPairGen uint = 0x00001055

// generateEdwardsKey creates an Edwards key pair on the token. It skips the
// test, rather than failing it, when the token has no EdDSA: SoftHSM2 has had
// it since 2.4, but a token that lacks the mechanism is a property of the
// environment and not a defect in this package.
func generateEdwardsKey(t *testing.T, p *Pool, label string, oid asn1.ObjectIdentifier) pkcs11.ObjectHandle {
	t.Helper()

	params, err := asn1.Marshal(oid)
	if err != nil {
		t.Fatalf("marshal curve OID: %v", err)
	}

	sess, err := p.Acquire(t.Context())
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	defer p.Release(sess)

	pubHandle, _, err := p.ctx.GenerateKeyPair(sess,
		[]*pkcs11.Mechanism{pkcs11.NewMechanism(ckmECEdwardsKeyPairGen, nil)},
		[]*pkcs11.Attribute{
			pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PUBLIC_KEY),
			pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, ckkECEdwards),
			pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
			pkcs11.NewAttribute(pkcs11.CKA_VERIFY, true),
			pkcs11.NewAttribute(pkcs11.CKA_EC_PARAMS, params),
			pkcs11.NewAttribute(pkcs11.CKA_LABEL, label),
		},
		[]*pkcs11.Attribute{
			pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PRIVATE_KEY),
			pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, ckkECEdwards),
			pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
			pkcs11.NewAttribute(pkcs11.CKA_PRIVATE, true),
			pkcs11.NewAttribute(pkcs11.CKA_SIGN, true),
			pkcs11.NewAttribute(pkcs11.CKA_LABEL, label),
		})
	if err != nil {
		t.Skipf("token cannot generate an Edwards key pair for %v (%v); skipping", oid, err)
	}
	return pubHandle
}

// The point of the Ed25519 path: a signature the token makes has to satisfy
// the standard library's verifier, not merely come back the right length.
func TestEd25519SignerVerifiesWithAStandardVerifier(t *testing.T) {
	cfg := testConfig(t)
	pool, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer pool.Close()

	generateEdwardsKey(t, pool, "ed25519-standard", oidEd25519)

	signer, err := NewSigner(pool, KeyByLabel("ed25519-standard"))
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}

	pub, ok := signer.Public().(ed25519.PublicKey)
	if !ok {
		t.Fatalf("Public() is %T, want ed25519.PublicKey", signer.Public())
	}
	if len(pub) != ed25519.PublicKeySize {
		t.Fatalf("public key is %d bytes, want %d", len(pub), ed25519.PublicKeySize)
	}
	if got := signer.Algorithm(); got != "EdDSA" {
		t.Errorf("Algorithm() = %q, want EdDSA", got)
	}

	// PureEdDSA signs the message, so crypto.Hash(0) is the contract.
	message := []byte("the message itself, not a digest of it")
	sig, err := signer.Sign(rand.Reader, message, crypto.Hash(0))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if !ed25519.Verify(pub, message, sig) {
		t.Fatal("ed25519.Verify rejected a signature from the token")
	}

	// A different message must not verify, or the check above proves nothing.
	if ed25519.Verify(pub, []byte("a different message"), sig) {
		t.Fatal("the signature verified over a message it was not made over")
	}
}

// Ed448 is verified by the token itself rather than by a Go implementation:
// the standard library has no Ed448, and this module deliberately keeps its
// single dependency rather than pulling one in for a test. That proves the
// plumbing - the right key, the right mechanism, the message passed through
// unhashed - but NOT interoperability with a third-party Ed448 verifier,
// which is a weaker claim than the Ed25519 test above makes.
func TestEd448SignerProducesASignatureTheTokenAccepts(t *testing.T) {
	cfg := testConfig(t)
	pool, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer pool.Close()

	pubHandle := generateEdwardsKey(t, pool, "ed448-standard", oidEd448)

	signer, err := NewSigner(pool, KeyByLabel("ed448-standard"))
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}

	raw, ok := signer.Public().([]byte)
	if !ok {
		t.Fatalf("Public() is %T, want []byte for Ed448", signer.Public())
	}
	if len(raw) != ed448PublicKeySize {
		t.Fatalf("public key is %d bytes, want %d", len(raw), ed448PublicKeySize)
	}
	if got := signer.Algorithm(); got != "EdDSA" {
		t.Errorf("Algorithm() = %q, want EdDSA", got)
	}

	message := []byte("the message itself, not a digest of it")
	sig, err := signer.Sign(rand.Reader, message, crypto.Hash(0))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	sess, err := pool.Acquire(t.Context())
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	defer pool.Release(sess)

	verify := func(msg []byte) error {
		if err := pool.ctx.VerifyInit(sess, []*pkcs11.Mechanism{pkcs11.NewMechanism(ckmEDDSA, nil)}, pubHandle); err != nil {
			return err
		}
		return pool.ctx.Verify(sess, msg, sig)
	}

	if err := verify(message); err != nil {
		t.Fatalf("the token rejected its own Ed448 signature: %v", err)
	}
	if err := verify([]byte("a different message")); err == nil {
		t.Fatal("the signature verified over a message it was not made over")
	}
}

// A pre-hashed call must be refused rather than signed: PureEdDSA hashes the
// message itself, so signing a digest produces a signature over the wrong
// thing that no verifier will accept.
func TestEdDSARefusesAPreHashedCall(t *testing.T) {
	cfg := testConfig(t)
	pool, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer pool.Close()

	generateEdwardsKey(t, pool, "ed25519-prehash", oidEd25519)

	signer, err := NewSigner(pool, KeyByLabel("ed25519-prehash"))
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}

	digest := make([]byte, 32)
	if _, err := signer.Sign(rand.Reader, digest, crypto.SHA256); err == nil {
		t.Fatal("Sign accepted a SHA-256 digest for an EdDSA key; it must refuse")
	}
}

func TestEdwardsCurveFromParams(t *testing.T) {
	mustOID := func(oid asn1.ObjectIdentifier) []byte {
		b, err := asn1.Marshal(oid)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		return b
	}
	mustString := func(s string) []byte {
		b, err := asn1.Marshal(s)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		return b
	}

	for _, tc := range []struct {
		name   string
		params []byte
		want   edwardsCurve
		refuse bool
	}{
		{name: "Ed25519 OID", params: mustOID(oidEd25519), want: edwardsEd25519},
		{name: "Ed448 OID", params: mustOID(oidEd448), want: edwardsEd448},
		{name: "edwards25519 name", params: mustString("edwards25519"), want: edwardsEd25519},
		{name: "edwards448 name", params: mustString("edwards448"), want: edwardsEd448},
		// A curve with no JWS algorithm must be refused, not guessed at from
		// whatever length of point happens to follow.
		{name: "P-256 OID is not an Edwards curve", params: mustOID(asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7}), refuse: true},
		{name: "unknown curve name", params: mustString("curve25519"), refuse: true},
		{name: "empty", params: nil, refuse: true},
		{name: "not ASN.1 at all", params: []byte{0xff, 0xfe, 0xfd}, refuse: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := edwardsCurveFromParams(tc.params)
			if tc.refuse {
				if err == nil {
					t.Fatalf("accepted %v, returning %q; it must refuse", tc.params, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("refused a valid curve: %v", err)
			}
			if got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}
