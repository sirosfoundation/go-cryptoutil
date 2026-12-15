package pkcs11pool

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/asn1"
	"encoding/hex"
	"errors"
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
		// Only a token that genuinely lacks the mechanism is grounds for a
		// skip. Treating every error that way would turn a wrong template,
		// a bad mechanism constant or a dead session into a green run with
		// all three Edwards tests silently skipped.
		var pErr pkcs11.Error
		if errors.As(err, &pErr) && (pErr == pkcs11.CKR_MECHANISM_INVALID ||
			pErr == pkcs11.CKR_FUNCTION_NOT_SUPPORTED ||
			pErr == pkcs11.CKR_CURVE_NOT_SUPPORTED ||
			pErr == pkcs11.CKR_ATTRIBUTE_VALUE_INVALID) {
			t.Skipf("token does not support Edwards keys on %v (%v); skipping", oid, pErr)
		}
		t.Fatalf("GenerateKeyPair for %v: %v", oid, err)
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

// Ed448 keys are read from the token, but signing with one is refused: it
// needs a CK_EDDSA_PARAMS that miekg/pkcs11 v1.1.2 cannot build. The refusal
// is the point. On SoftHSM, which does not enforce the parameter, signing
// would appear to work and would then fail on a token that does - and that
// failure would reach Sign's recovery path and churn a healthy session.
// Tracked in #73.
func TestEd448KeyIsReadButSigningIsRefused(t *testing.T) {
	cfg := testConfig(t)
	pool, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer pool.Close()

	generateEdwardsKey(t, pool, "ed448-standard", oidEd448)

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

	if _, err := signer.Sign(rand.Reader, []byte("a message"), crypto.Hash(0)); err == nil {
		t.Fatal("Sign produced an Ed448 signature; it must refuse until CK_EDDSA_PARAMS is supported")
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

// ed25519.Options reports HashFunc() == 0 whether or not it carries a
// context, so a context would slip past the pre-hash check and be dropped.
// The caller would get a plain Ed25519 signature that does not verify under
// the options it asked for, which is worse than an error.
func TestEd25519ctxIsRefused(t *testing.T) {
	cfg := testConfig(t)
	pool, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer pool.Close()

	generateEdwardsKey(t, pool, "ed25519-ctx", oidEd25519)

	signer, err := NewSigner(pool, KeyByLabel("ed25519-ctx"))
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}

	message := []byte("a message")
	if _, err := signer.Sign(rand.Reader, message, &ed25519.Options{Context: "protocol-a"}); err == nil {
		t.Fatal("Sign accepted an Ed25519ctx request and would have dropped the context")
	}
	// An empty context is plain Ed25519 and must still work, or the check
	// above is just refusing every ed25519.Options.
	if _, err := signer.Sign(rand.Reader, message, &ed25519.Options{}); err != nil {
		t.Errorf("Sign refused plain ed25519.Options: %v", err)
	}
}

// The unwrap heuristic must not corrupt a raw key that happens to parse as an
// OCTET STRING. This one is a valid Ed25519 public key beginning 0x04 0x1e.
func TestEdwardsPointThatLooksLikeAnOctetString(t *testing.T) {
	raw, err := hex.DecodeString("041ece2a6b731ce1d24927fa80de1224f26cf76b3bf35581045ab5027d0dffcf")
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		t.Fatalf("fixture is %d bytes, want %d", len(raw), ed25519.PublicKeySize)
	}
	// It really does parse as an OCTET STRING - that is the trap.
	var unwrapped []byte
	if rest, err := asn1.Unmarshal(raw, &unwrapped); err != nil || len(rest) != 0 {
		t.Fatalf("fixture no longer parses as an OCTET STRING, so it tests nothing: %v", err)
	}
	if len(unwrapped) == ed25519.PublicKeySize {
		t.Fatal("fixture unwraps to a full-size key, so it tests nothing")
	}

	if _, err := edwardsPublicKeyFromPoint(edwardsEd25519, raw); err != nil {
		t.Fatalf("a valid raw key that parses as an OCTET STRING was rejected: %v", err)
	}
}
