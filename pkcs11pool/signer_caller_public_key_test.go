package pkcs11pool

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/miekg/pkcs11"
)

// generateECKeyWithoutPublicObject makes the layout issue #75 is about: a
// token that holds a private key and no CKO_PUBLIC_KEY beside it.
//
// SoftHSM always creates both halves, so the public object is destroyed
// afterwards - which is the point of the helper. A test that merely left the
// public key in place would be testing the ordinary constructor's token with
// a different entry point, and would pass whether or not the new one can do
// without it.
func generateECKeyWithoutPublicObject(t *testing.T, pool *Pool, curve string) (string, *ecdsa.PublicKey) {
	t.Helper()

	kid, _, err := pool.GenerateECKey(context.Background(), curve)
	if err != nil {
		t.Fatalf("GenerateECKey: %v", err)
	}

	session, err := pool.Acquire(t.Context())
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	defer pool.Release(session)

	handle, err := pool.FindPublicKey(session, KeyByID([]byte(kid)))
	if err != nil {
		t.Fatalf("FindPublicKey: %v", err)
	}
	pub, err := pool.ExtractECPublicKey(session, handle)
	if err != nil {
		t.Fatalf("ExtractECPublicKey: %v", err)
	}
	if err := pool.Ctx().DestroyObject(session, handle); err != nil {
		t.Fatalf("DestroyObject (public key): %v", err)
	}
	return kid, pub
}

// The constructor exists for tokens the ordinary one cannot serve, so the
// test states both halves: NewSigner refuses this token, and the new
// constructor signs on it.
func TestAKeyWithNoPublicObjectCanStillSign(t *testing.T) {
	cfg := testConfig(t)
	pool, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer pool.Close()

	kid, pub := generateECKeyWithoutPublicObject(t, pool, "P-256")
	sel := KeyByID([]byte(kid))

	if _, err := NewSigner(pool, sel); err == nil {
		t.Fatal("NewSigner must refuse a token with no public-key object; if it does not, this constructor has no reason to exist")
	}

	signer, err := NewSignerForPublicKey(pool, sel, pub)
	if err != nil {
		t.Fatalf("NewSignerForPublicKey: %v", err)
	}
	if !publicKeysEqual(signer.Public(), pub) {
		t.Error("the signer reports a public key other than the one it was given")
	}
	if alg := signer.Algorithm(); alg != "ES256" {
		t.Errorf("Algorithm() = %q, want ES256", alg)
	}

	digest := sha256.Sum256([]byte("a message to sign"))
	sig, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if !ecdsa.VerifyASN1(pub, digest[:], sig) {
		t.Error("the signature does not verify under the public key the signer was built with")
	}
}

// The whole point of the constructor: a public key that does not belong to
// the private key is refused, rather than handed back as a signer that
// produces signatures verifying nowhere.
func TestAPublicKeyFromAnotherKeyIsRefused(t *testing.T) {
	cfg := testConfig(t)
	pool, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer pool.Close()

	mineKid, _ := generateECKeyWithoutPublicObject(t, pool, "P-256")
	_, theirs := generateECKeyWithoutPublicObject(t, pool, "P-256")

	_, err = NewSignerForPublicKey(pool, KeyByID([]byte(mineKid)), theirs)
	if err == nil {
		t.Fatal("a public key belonging to a different private key was accepted")
	}
	if !strings.Contains(err.Error(), "does not belong") {
		t.Errorf("error should say the key pair does not match, got: %v", err)
	}
}

// A public key of the wrong kind entirely is named as such before any
// mechanism is run, so the deployment reads which two things disagreed.
func TestAPublicKeyOfTheWrongTypeIsRefused(t *testing.T) {
	cfg := testConfig(t)
	pool, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer pool.Close()

	kid, _ := generateECKeyWithoutPublicObject(t, pool, "P-256")

	rsaPub := generateRSAKey(t, pool, "rsa-for-mismatch")

	_, err = NewSignerForPublicKey(pool, KeyByID([]byte(kid)), rsaPub)
	if err == nil {
		t.Fatal("an RSA public key was accepted for an EC private key")
	}
	// Named as a type mismatch, not reported as a failed probe: an RSA
	// mechanism run against an EC private key fails at the token too, and
	// that error says only that signing did not work. The deployment needs
	// to read which two things disagreed.
	if !strings.Contains(err.Error(), "the private key on the token is key type") {
		t.Errorf("error should name the mismatch between the supplied key and the token's, got: %v", err)
	}
	if !strings.Contains(err.Error(), "RSA") {
		t.Errorf("error should name the supplied key's type, got: %v", err)
	}
}

// An RSA token key with no public object signs too, and its probe runs under
// the RSA path rather than the EC one.
func TestAnRSAKeyWithNoPublicObjectCanStillSign(t *testing.T) {
	cfg := testConfig(t)
	pool, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer pool.Close()

	label := "rsa-no-public"
	pub := generateRSAKey(t, pool, label)

	session, err := pool.Acquire(t.Context())
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	handle, err := pool.FindPublicKey(session, KeyByLabel(label))
	if err != nil {
		pool.Release(session)
		t.Fatalf("FindPublicKey: %v", err)
	}
	if err := pool.Ctx().DestroyObject(session, handle); err != nil {
		pool.Release(session)
		t.Fatalf("DestroyObject: %v", err)
	}
	pool.Release(session)

	signer, err := NewSignerForPublicKey(pool, KeyByLabel(label), pub)
	if err != nil {
		t.Fatalf("NewSignerForPublicKey: %v", err)
	}

	digest := sha256.Sum256([]byte("a message to sign"))
	sig, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig); err != nil {
		t.Errorf("the signature does not verify: %v", err)
	}
}

// The layout the issue describes end to end: a private key and the
// certificate that goes with it, and nothing else.
func TestASignerIsBuiltFromTheCertificateOnTheToken(t *testing.T) {
	cfg := testConfig(t)
	pool, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer pool.Close()

	kid, pub := generateECKeyWithoutPublicObject(t, pool, "P-256")
	sel := KeyByID([]byte(kid))

	importCertificateForKey(t, pool, sel, pub, "token key")

	signer, err := NewSignerFromCertificate(pool, sel)
	if err != nil {
		t.Fatalf("NewSignerFromCertificate: %v", err)
	}
	if !publicKeysEqual(signer.Public(), pub) {
		t.Error("the signer did not take the public key from the certificate")
	}

	digest := sha256.Sum256([]byte("a message to sign"))
	sig, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if !ecdsa.VerifyASN1(pub, digest[:], sig) {
		t.Error("the signature does not verify under the certificate's public key")
	}
}

// A certificate sitting next to a key is not evidence that it describes it,
// so the same proof runs on this path.
func TestACertificateForAnotherKeyIsRefused(t *testing.T) {
	cfg := testConfig(t)
	pool, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer pool.Close()

	kid, _ := generateECKeyWithoutPublicObject(t, pool, "P-256")
	_, theirs := generateECKeyWithoutPublicObject(t, pool, "P-256")
	sel := KeyByID([]byte(kid))

	importCertificateForKey(t, pool, sel, theirs, "someone else")

	if _, err := NewSignerFromCertificate(pool, sel); err == nil {
		t.Fatal("a certificate describing a different key was accepted")
	}
}

// importCertificateForKey puts a certificate carrying pub on the token under
// the key's own selector. The certificate is self-signed by a throwaway key;
// what matters here is whose public key it carries, not who signed it.
func importCertificateForKey(t *testing.T, pool *Pool, sel KeySelector, pub crypto.PublicKey, cn string) {
	t.Helper()

	issuer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, issuer)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}

	session, err := pool.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Release(session)

	attrs := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_CERTIFICATE),
		pkcs11.NewAttribute(pkcs11.CKA_CERTIFICATE_TYPE, pkcs11.CKC_X_509),
		pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
		pkcs11.NewAttribute(pkcs11.CKA_ID, sel.ID),
		pkcs11.NewAttribute(pkcs11.CKA_SUBJECT, parsed.RawSubject),
		pkcs11.NewAttribute(pkcs11.CKA_VALUE, der),
	}
	if sel.Label != "" {
		attrs = append(attrs, pkcs11.NewAttribute(pkcs11.CKA_LABEL, sel.Label))
	}
	if _, err := pool.Ctx().CreateObject(session, attrs); err != nil {
		t.Fatalf("CreateObject (certificate): %v", err)
	}
}

// Nothing is built without a public key to prove the pair against.
func TestNoPublicKeyIsRefused(t *testing.T) {
	cfg := testConfig(t)
	pool, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer pool.Close()

	kid, _ := generateECKeyWithoutPublicObject(t, pool, "P-256")

	for name, pub := range map[string]crypto.PublicKey{
		"nil":                  nil,
		"a typed nil RSA key":  (*rsa.PublicKey)(nil),
		"a typed nil EC key":   (*ecdsa.PublicKey)(nil),
		"an empty Ed25519 key": ed25519.PublicKey(nil),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := NewSignerForPublicKey(pool, KeyByID([]byte(kid)), pub); err == nil {
				t.Errorf("%s was accepted as a public key", name)
			}
		})
	}
}

// The probe must be over the whole digest, so each curve gets a hash it can
// sign without truncation, and a curve with no such hash is refused rather
// than given SHA-256 by default.
func TestEachCurveGetsItsOwnProbeHash(t *testing.T) {
	for _, tc := range []struct {
		curve elliptic.Curve
		want  crypto.Hash
	}{
		{elliptic.P256(), crypto.SHA256},
		{elliptic.P384(), crypto.SHA384},
		{elliptic.P521(), crypto.SHA512},
	} {
		got, err := ecdsaProbeHash(tc.curve)
		if err != nil {
			t.Fatalf("%s: %v", tc.curve.Params().Name, err)
		}
		if got != tc.want {
			t.Errorf("%s: probe hash = %v, want %v", tc.curve.Params().Name, got, tc.want)
		}
	}

	if _, err := ecdsaProbeHash(nil); err == nil {
		t.Error("a nil curve must be refused")
	}
	if _, err := ecdsaProbeHash(elliptic.P224()); err == nil {
		t.Error("a curve with no JWS algorithm must be refused rather than given a default hash")
	}
}

// Ed448 cannot be probed, because it cannot be signed (#73). An unproved
// signer is exactly what this constructor exists to refuse, so it is refused
// here too rather than returned with the proof skipped.
func TestAKeyThatCannotBeProvedIsRefused(t *testing.T) {
	ed448Pub := make([]byte, ed448PublicKeySize)

	if _, _, err := keyTypeForPublicKey(ed448Pub); err == nil {
		t.Error("a raw Ed448 public key must be refused: no probe can be signed for it")
	}

	// And the probe itself refuses the curve, so a signer that reached it by
	// another route is still not handed back.
	s := &Signer{keyType: ckkECEdwards, edCurve: edwardsEd448, publicKey: ed448Pub}
	if err := s.proveKeyPair(0, 0); err == nil {
		t.Error("proveKeyPair must refuse Ed448")
	}
}

// A P-384 key proves under SHA-384, which is the path a single P-256 test
// would never run.
func TestAP384KeyWithNoPublicObjectCanStillSign(t *testing.T) {
	cfg := testConfig(t)
	pool, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer pool.Close()

	kid, pub := generateECKeyWithoutPublicObject(t, pool, "P-384")

	signer, err := NewSignerForPublicKey(pool, KeyByID([]byte(kid)), pub)
	if err != nil {
		t.Fatalf("NewSignerForPublicKey: %v", err)
	}
	if alg := signer.Algorithm(); alg != "ES384" {
		t.Errorf("Algorithm() = %q, want ES384", alg)
	}
}

// A selector that names two private keys is refused. FindPrivateKey takes
// the first match and Sign repeats the lookup on every checkout, so the pair
// proved at construction need not be the pair signed with later - which
// would defeat the proof these constructors exist for.
func TestASelectorThatNamesTwoPrivateKeysIsRefused(t *testing.T) {
	cfg := testConfig(t)
	pool, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer pool.Close()

	const label = "two-keys-one-label"
	pub := generateRSAKey(t, pool, label)
	generateRSAKey(t, pool, label)

	_, err = NewSignerForPublicKey(pool, KeyByLabel(label), pub)
	if err == nil {
		t.Fatal("an ambiguous selector was accepted")
	}
	if !strings.Contains(err.Error(), "more than one private key") {
		t.Errorf("error should name the ambiguity, got: %v", err)
	}
}

// The probe signs under the mechanism this signer will actually use, which
// for RSA is decided by the configured algorithm. A key the token restricts
// to one of the two paddings must not be refused on the other.
func TestTheRSAProbeFollowsTheConfiguredAlgorithm(t *testing.T) {
	for _, tc := range []struct {
		algorithm string
		wantHash  crypto.Hash
		wantPSS   bool
	}{
		{"", crypto.SHA256, false},
		{"RS256", crypto.SHA256, false},
		{"RS384", crypto.SHA384, false},
		{"RS512", crypto.SHA512, false},
		{"PS256", crypto.SHA256, true},
		{"PS384", crypto.SHA384, true},
		{"PS512", crypto.SHA512, true},
	} {
		t.Run(tc.algorithm, func(t *testing.T) {
			hash, pss := rsaProbeOptions(tc.algorithm)
			if hash != tc.wantHash {
				t.Errorf("hash = %v, want %v", hash, tc.wantHash)
			}
			if (pss != nil) != tc.wantPSS {
				t.Errorf("PSS = %v, want %v", pss != nil, tc.wantPSS)
			}
			if pss != nil && pss.Hash != tc.wantHash {
				t.Errorf("PSS hash = %v, want %v", pss.Hash, tc.wantHash)
			}
		})
	}
}

// End to end on a key the token will only sign with CKM_RSA_PKCS_PSS: the
// default probe is refused by the token, and a PS256 signer is built.
func TestAPSSOnlyKeyIsProvedUnderPSS(t *testing.T) {
	cfg := testConfig(t)
	pool, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer pool.Close()

	const label = "pss-only"
	pub := generateRSAKeyAllowing(t, pool, label, pkcs11.CKM_RSA_PKCS_PSS)

	if _, err := NewSignerForPublicKey(pool, KeyByLabel(label), pub); err == nil {
		t.Skip("this token does not enforce CKA_ALLOWED_MECHANISMS, so a PKCS#1 v1.5 probe is not refused and the PSS path cannot be told apart here")
	}

	signer, err := NewSignerForPublicKey(pool, KeyByLabel(label), pub, WithAlgorithm("PS256"))
	if err != nil {
		t.Fatalf("a PS256 signer must be built for a PSS-only key: %v", err)
	}

	digest := sha256.Sum256([]byte("a message to sign"))
	opts := &rsa.PSSOptions{Hash: crypto.SHA256, SaltLength: rsa.PSSSaltLengthEqualsHash}
	sig, err := signer.Sign(rand.Reader, digest[:], opts)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := rsa.VerifyPSS(pub, crypto.SHA256, digest[:], sig, opts); err != nil {
		t.Errorf("the signature does not verify: %v", err)
	}
}

// generateRSAKeyAllowing creates an RSA key the token is told to use with
// only the given mechanisms.
func generateRSAKeyAllowing(t *testing.T, p *Pool, label string, mechs ...uint) *rsa.PublicKey {
	t.Helper()

	sess, err := p.Acquire(t.Context())
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	defer p.Release(sess)

	// CKA_ALLOWED_MECHANISMS is an array of CK_MECHANISM_TYPE, which is a
	// CK_ULONG. miekg/pkcs11 has no typed value for it, so the bytes are
	// laid out by hand: 8 bytes little-endian each, which is what the
	// module ABI is on the linux/amd64 this test runs on. A token on
	// another ABI reads them as something else and refuses the key, which
	// the skip below turns into a skip rather than a failure.
	allowed := make([]byte, 0, len(mechs)*8)
	for _, m := range mechs {
		var word [8]byte
		binary.LittleEndian.PutUint64(word[:], uint64(m))
		allowed = append(allowed, word[:]...)
	}

	pubTemplate := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PUBLIC_KEY),
		pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, pkcs11.CKK_RSA),
		pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
		pkcs11.NewAttribute(pkcs11.CKA_VERIFY, true),
		pkcs11.NewAttribute(pkcs11.CKA_MODULUS_BITS, 2048),
		pkcs11.NewAttribute(pkcs11.CKA_PUBLIC_EXPONENT, []byte{1, 0, 1}),
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, label),
	}
	privTemplate := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PRIVATE_KEY),
		pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, pkcs11.CKK_RSA),
		pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
		pkcs11.NewAttribute(pkcs11.CKA_PRIVATE, true),
		pkcs11.NewAttribute(pkcs11.CKA_SIGN, true),
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, label),
		pkcs11.NewAttribute(pkcs11.CKA_ALLOWED_MECHANISMS, allowed),
	}

	pubHandle, _, err := p.ctx.GenerateKeyPair(sess,
		[]*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_RSA_PKCS_KEY_PAIR_GEN, nil)},
		pubTemplate, privTemplate)
	if err != nil {
		t.Skipf("this token refused CKA_ALLOWED_MECHANISMS: %v", err)
	}

	pub, err := p.ExtractRSAPublicKey(sess, pubHandle)
	if err != nil {
		t.Fatalf("ExtractRSAPublicKey: %v", err)
	}
	return pub
}

// Ed25519 on a token that holds no public-key object. This is the third
// prover, and the only one whose probe signs the message rather than a
// digest.
func TestAnEd25519KeyWithNoPublicObjectCanStillSign(t *testing.T) {
	cfg := testConfig(t)
	pool, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer pool.Close()

	const label = "ed25519-no-public"
	pubHandle := generateEdwardsKey(t, pool, label, oidEd25519)

	session, err := pool.Acquire(t.Context())
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	raw, _, err := pool.ExtractEdwardsPublicKey(session, pubHandle)
	if err != nil {
		pool.Release(session)
		t.Fatalf("ExtractEdwardsPublicKey: %v", err)
	}
	if err := pool.Ctx().DestroyObject(session, pubHandle); err != nil {
		pool.Release(session)
		t.Fatalf("DestroyObject: %v", err)
	}
	pool.Release(session)

	pub, ok := raw.(ed25519.PublicKey)
	if !ok {
		t.Fatalf("expected an ed25519.PublicKey, got %T", raw)
	}

	signer, err := NewSignerForPublicKey(pool, KeyByLabel(label), pub)
	if err != nil {
		t.Fatalf("NewSignerForPublicKey: %v", err)
	}
	if alg := signer.Algorithm(); alg != "EdDSA" {
		t.Errorf("Algorithm() = %q, want EdDSA", alg)
	}

	message := []byte("PureEdDSA signs the message, not a digest")
	sig, err := signer.Sign(rand.Reader, message, crypto.Hash(0))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if !ed25519.Verify(pub, message, sig) {
		t.Error("the signature does not verify under the public key the signer was built with")
	}

	// And the proof is a real one on this path too.
	other, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewSignerForPublicKey(pool, KeyByLabel(label), other); err == nil {
		t.Error("an Ed25519 public key from another key was accepted")
	}
}

// NewSignerFromCertificate has nothing to take a public key from when the
// token holds no certificate under the selector.
func TestACertificateIsNeededToBuildFromOne(t *testing.T) {
	cfg := testConfig(t)
	pool, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer pool.Close()

	kid, _ := generateECKeyWithoutPublicObject(t, pool, "P-256")

	if _, err := NewSignerFromCertificate(pool, KeyByID([]byte(kid))); err == nil {
		t.Fatal("a signer was built with no certificate to take a public key from")
	}
}

// A public key that is the right type but not a usable key is named as such,
// rather than reaching a mechanism and coming back as a token error.
func TestAnIncompletePublicKeyIsNamed(t *testing.T) {
	for name, pub := range map[string]crypto.PublicKey{
		"an EC key with no curve":    &ecdsa.PublicKey{X: big.NewInt(1), Y: big.NewInt(2)},
		"an EC key with no point":    &ecdsa.PublicKey{Curve: elliptic.P256()},
		"an RSA key with no modulus": &rsa.PublicKey{E: 65537},
		"an RSA key with no exponent": &rsa.PublicKey{
			N: big.NewInt(1),
		},
		"an Ed25519 key of the wrong length": ed25519.PublicKey(make([]byte, 31)),
		"a symmetric key":                    []byte("not a public key at all"),
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := keyTypeForPublicKey(pub); err == nil {
				t.Errorf("%s was accepted", name)
			}
		})
	}
}

// keyTypeName is only ever read in an error message, so what matters is
// that it names each type this package can sign with.
func TestEachKeyTypeIsNamed(t *testing.T) {
	for kt, want := range map[uint]string{
		pkcs11.CKK_EC:  "ECDSA",
		pkcs11.CKK_RSA: "RSA",
		ckkECEdwards:   "Edwards",
	} {
		if got := keyTypeName(kt); got != want {
			t.Errorf("keyTypeName(%d) = %q, want %q", kt, got, want)
		}
	}
	if got := keyTypeName(pkcs11.CKK_DSA); got == "" || got == "ECDSA" {
		t.Errorf("an unnamed key type must still describe itself, got %q", got)
	}
}

// The RSA provers have their own mismatch path, under each padding. Only the
// ECDSA one was exercised before, and the three do not share the comparison.
func TestAnRSAPublicKeyFromAnotherKeyIsRefused(t *testing.T) {
	cfg := testConfig(t)
	pool, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer pool.Close()

	generateRSAKey(t, pool, "rsa-mine")
	theirs := generateRSAKey(t, pool, "rsa-theirs")

	for name, opts := range map[string][]SignerOption{
		"under PKCS#1 v1.5": nil,
		"under PSS":         {WithAlgorithm("PS256")},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := NewSignerForPublicKey(pool, KeyByLabel("rsa-mine"), theirs, opts...)
			if err == nil {
				t.Fatal("an RSA public key belonging to a different private key was accepted")
			}
			if !strings.Contains(err.Error(), "does not belong") {
				t.Errorf("error should say the key pair does not match, got: %v", err)
			}
		})
	}
}

// A selector that names nothing is a missing key, not an ambiguous one.
func TestASelectorThatNamesNoPrivateKeyIsRefused(t *testing.T) {
	cfg := testConfig(t)
	pool, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer pool.Close()

	_, pub := generateECKeyWithoutPublicObject(t, pool, "P-256")

	_, err = NewSignerForPublicKey(pool, KeyByLabel("no-such-key"), pub)
	if err == nil {
		t.Fatal("a signer was built for a key the token does not hold")
	}
	if !strings.Contains(err.Error(), "not found") {
		t.Errorf("error should say the key was not found, got: %v", err)
	}
}

// proveKeyPair refuses a key type it has no prover for, rather than
// returning a signer whose pair was never checked.
func TestAKeyTypeWithNoProverIsRefused(t *testing.T) {
	s := &Signer{keyType: pkcs11.CKK_DSA, publicKey: ed25519.PublicKey(make([]byte, ed25519.PublicKeySize))}
	if err := s.proveKeyPair(0, 0); err == nil {
		t.Error("a key type with no prover must be refused")
	}
}

// A certificate object the token holds but cannot be parsed is an error,
// not a signer built from whatever came back.
func TestAnUnreadableCertificateIsRefused(t *testing.T) {
	cfg := testConfig(t)
	pool, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer pool.Close()

	kid, _ := generateECKeyWithoutPublicObject(t, pool, "P-256")
	sel := KeyByID([]byte(kid))

	session, err := pool.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	_, err = pool.Ctx().CreateObject(session, []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_CERTIFICATE),
		pkcs11.NewAttribute(pkcs11.CKA_CERTIFICATE_TYPE, pkcs11.CKC_X_509),
		pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
		pkcs11.NewAttribute(pkcs11.CKA_ID, sel.ID),
		pkcs11.NewAttribute(pkcs11.CKA_SUBJECT, []byte{0x30, 0x00}),
		pkcs11.NewAttribute(pkcs11.CKA_VALUE, []byte("this is not a certificate")),
	})
	pool.Release(session)
	if err != nil {
		t.Skipf("this token refused to store an unparseable certificate: %v", err)
	}

	if _, err := NewSignerFromCertificate(pool, sel); err == nil {
		t.Fatal("a signer was built from a certificate that does not parse")
	}
}
