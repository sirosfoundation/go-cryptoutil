//go:build !windows

// eddsaParamsSize and ckULongSize are defined only in eddsa_params.go,
// which is !windows: on Windows pureEdDSAParams refuses Ed448 rather than
// guess the CK_EDDSA_PARAMS layout, so there is no size to assert there.

package pkcs11pool

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/asn1"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/miekg/pkcs11"
)

// ed448SPKI wraps a raw Ed448 public key as the SubjectPublicKeyInfo of RFC
// 8410 section 4: an AlgorithmIdentifier carrying the curve OID and no
// parameters, then the key itself in a BIT STRING.
func ed448SPKI(raw []byte) ([]byte, error) {
	return asn1.Marshal(struct {
		Algo struct{ Algorithm asn1.ObjectIdentifier }
		Key  asn1.BitString
	}{
		Algo: struct{ Algorithm asn1.ObjectIdentifier }{Algorithm: oidEd448},
		Key:  asn1.BitString{Bytes: raw, BitLength: len(raw) * 8},
	})
}

// verifyEd448 checks a signature with OpenSSL rather than with the token
// that made it.
//
// The independence is the whole point. A token asked to verify under the
// same mechanism and the same parameter it signed under agrees with itself:
// a phFlag the token read as true would produce an Ed448ph signature, and
// that token's own verify would accept it. Only a verifier doing pure Ed448,
// told nothing but the key, can tell the two apart.
func verifyEd448(t *testing.T, pub, message, sig []byte, want bool) {
	t.Helper()

	bin, err := exec.LookPath("openssl")
	if err != nil {
		if mustHaveToken() {
			t.Fatalf("openssl is not on PATH, so an Ed448 signature cannot be checked by anything but the token that made it: %v", err)
		}
		t.Skip("openssl not found; skipping the independent Ed448 verification")
	}

	spki, err := ed448SPKI(pub)
	if err != nil {
		t.Fatalf("encode SubjectPublicKeyInfo: %v", err)
	}

	dir := t.TempDir()
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cmd := exec.Command(bin, "pkeyutl", "-verify",
		"-pubin", "-inkey", write("pub.der", spki), "-keyform", "DER",
		"-rawin", "-in", write("msg", message),
		"-sigfile", write("sig", sig))
	// A bare environment on purpose: the SoftHSMv3 CI job exports an
	// LD_LIBRARY_PATH for the OpenSSL that token was built against, and the
	// system openssl binary was not built against it.
	cmd.Env = []string{"PATH=/usr/local/bin:/usr/bin:/bin"}

	out, err := cmd.CombinedOutput()
	switch {
	case want && err != nil:
		t.Fatalf("openssl rejected a pure Ed448 signature the token made: %v\n%s", err, out)
	case !want && err == nil:
		t.Fatalf("openssl accepted a signature it should not have:\n%s", out)
	}
}

// The point of the Ed448 path, and what #73 was waiting for: a signature the
// token makes under a hand-built CK_EDDSA_PARAMS has to satisfy a verifier
// that was told nothing about how it was made.
func TestAnEd448KeyOnTheTokenSignsAndVerifies(t *testing.T) {
	cfg := testConfig(t)
	pool, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer pool.Close()

	generateEdwardsKey(t, pool, "ed448-signing", oidEd448)

	signer, err := NewSigner(pool, KeyByLabel("ed448-signing"))
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	pub, ok := signer.Public().([]byte)
	if !ok {
		t.Fatalf("Public() is %T, want []byte for Ed448", signer.Public())
	}

	// PureEdDSA signs the message, so crypto.Hash(0) is the contract.
	message := []byte("the message itself, not a digest of it")
	sig, err := signer.Sign(rand.Reader, message, crypto.Hash(0))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if len(sig) != 114 {
		t.Errorf("Ed448 signature is %d bytes, want 114 (RFC 8032 section 5.2)", len(sig))
	}

	verifyEd448(t, pub, message, sig, true)
	// Without this the check above would pass for a verifier that accepts
	// anything put in front of it.
	verifyEd448(t, pub, []byte("a different message"), sig, false)
}

// assertPureEdDSAParams checks a parameter is the struct the token expects,
// asking for pure mode with no context: phFlag CK_FALSE, ulContextDataLen 0,
// pContextData NULL. A phFlag left true would ask the token for Ed448ph,
// which signs something else entirely.
func assertPureEdDSAParams(t *testing.T, got []byte) {
	t.Helper()
	if len(got) != eddsaParamsSize {
		t.Fatalf("parameter is %d bytes, want sizeof(CK_EDDSA_PARAMS) = %d", len(got), eddsaParamsSize)
	}
	for i, b := range got {
		if b != 0 {
			t.Fatalf("byte %d of CK_EDDSA_PARAMS is 0x%02x, want 0 for pure mode with no context", i, b)
		}
	}
}

// Which curves carry the parameter, and what the overrides do to that.
func TestTheEdDSAParameterFollowsTheCurve(t *testing.T) {
	paramOf := func(t *testing.T, curve edwardsCurve, mode EdDSAParameterMode) []byte {
		t.Helper()
		mech, err := eddsaMechanism(curve, mode)
		if err != nil {
			t.Fatalf("eddsaMechanism(%q, %v): %v", curve, mode, err)
		}
		if len(mech) != 1 || mech[0].Mechanism != ckmEDDSA {
			t.Fatalf("eddsaMechanism(%q, %v) built %d mechanisms, want one CKM_EDDSA", curve, mode, len(mech))
		}
		return mech[0].Parameter
	}

	for _, tc := range []struct {
		name  string
		curve edwardsCurve
		mode  EdDSAParameterMode
		want  bool
	}{
		// v3.2 Table 73: required for Ed448, optional for Ed25519 where
		// absence already means pure mode.
		{name: "Ed448 by default", curve: edwardsEd448, mode: EdDSAParametersPerSpec, want: true},
		{name: "Ed25519 by default", curve: edwardsEd25519, mode: EdDSAParametersPerSpec, want: false},
		{name: "Ed25519 when always", curve: edwardsEd25519, mode: EdDSAParametersAlways, want: true},
		{name: "Ed448 when always", curve: edwardsEd448, mode: EdDSAParametersAlways, want: true},
		{name: "Ed448 when never", curve: edwardsEd448, mode: EdDSAParametersNever, want: false},
		{name: "Ed25519 when never", curve: edwardsEd25519, mode: EdDSAParametersNever, want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := paramOf(t, tc.curve, tc.mode)
			if !tc.want {
				if len(got) != 0 {
					t.Fatalf("a %d-byte parameter was sent where none was wanted", len(got))
				}
				return
			}
			assertPureEdDSAParams(t, got)
		})
	}
}

// What makes the test above worth anything: a token that reads the
// parameter refuses a wrong-sized one. On a token that ignores it there is
// nothing to assert, and the signing test is then only as good as the
// other token in CI.
func TestATokenThatReadsTheParameterRefusesAWrongSizedOne(t *testing.T) {
	cfg := testConfig(t)
	pool, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer pool.Close()

	generateEdwardsKey(t, pool, "ed448-paramsize", oidEd448)

	sess, err := pool.Acquire(t.Context())
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	defer pool.Release(sess)

	priv, err := pool.FindPrivateKey(sess, KeyByLabel("ed448-paramsize"))
	if err != nil {
		t.Fatalf("FindPrivateKey: %v", err)
	}

	// One byte short of the real struct on any ABI, so no token can read it
	// as a CK_EDDSA_PARAMS.
	wrong := make([]byte, eddsaParamsSize-1)
	err = pool.ctx.SignInit(sess, []*pkcs11.Mechanism{pkcs11.NewMechanism(ckmEDDSA, wrong)}, priv)
	if err == nil {
		t.Skipf("this token accepts a %d-byte CK_EDDSA_PARAMS, so it does not read the parameter and cannot confirm the layout", len(wrong))
	}

	// It reads the parameter. Then the size this package sends has to be
	// the one it wants.
	right, err := pureEdDSAParams()
	if err != nil {
		t.Fatalf("pureEdDSAParams: %v", err)
	}
	if err := pool.ctx.SignInit(sess, []*pkcs11.Mechanism{pkcs11.NewMechanism(ckmEDDSA, right)}, priv); err != nil {
		t.Fatalf("a token that reads CK_EDDSA_PARAMS refused the %d bytes this package sends: %v", len(right), err)
	}
	if _, err := pool.ctx.Sign(sess, []byte("a message")); err != nil {
		t.Fatalf("Sign: %v", err)
	}
}

// miekg/pkcs11 panics on anything but exactly one mechanism. A signing path
// that panics takes the caller's process down, so the count is checked
// before the library sees it. No token is touched: the check comes first.
func TestEdDSASigningRefusesAMechanismListItCannotUse(t *testing.T) {
	var pool Pool
	for _, mech := range [][]*pkcs11.Mechanism{
		nil,
		{},
		{pkcs11.NewMechanism(ckmEDDSA, nil), pkcs11.NewMechanism(ckmEDDSA, nil)},
	} {
		if _, err := pool.signEdDSAWith(0, 0, []byte("a message"), mech); err == nil {
			t.Errorf("a list of %d mechanisms was accepted; miekg/pkcs11 would have panicked on it", len(mech))
		}
	}
}

// The option has to reach the mechanism, not just the options struct, so it
// is exercised through NewSigner and a real signature rather than asserted
// on eddsaMechanism alone.
func TestTheParameterOverrideReachesTheToken(t *testing.T) {
	cfg := testConfig(t)
	pool, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer pool.Close()

	t.Run("Ed25519 signs with a parameter it would not normally be sent", func(t *testing.T) {
		generateEdwardsKey(t, pool, "ed25519-always", oidEd25519)
		signer, err := NewSigner(pool, KeyByLabel("ed25519-always"),
			WithEdDSAParameters(EdDSAParametersAlways))
		if err != nil {
			t.Fatalf("NewSigner: %v", err)
		}
		pub, ok := signer.Public().(ed25519.PublicKey)
		if !ok {
			t.Fatalf("Public() is %T, want ed25519.PublicKey", signer.Public())
		}
		message := []byte("signed under an explicit CK_EDDSA_PARAMS")
		sig, err := signer.Sign(rand.Reader, message, crypto.Hash(0))
		if err != nil {
			t.Fatalf("Sign: %v", err)
		}
		if !ed25519.Verify(pub, message, sig) {
			t.Error("the signature made under an explicit parameter does not verify as pure Ed25519")
		}
	})

	t.Run("Ed448 signs with no parameter at all", func(t *testing.T) {
		generateEdwardsKey(t, pool, "ed448-never", oidEd448)
		signer, err := NewSigner(pool, KeyByLabel("ed448-never"),
			WithEdDSAParameters(EdDSAParametersNever))
		if err != nil {
			t.Fatalf("NewSigner: %v", err)
		}
		pub, ok := signer.Public().([]byte)
		if !ok {
			t.Fatalf("Public() is %T, want []byte for Ed448", signer.Public())
		}
		message := []byte("signed with the parameter suppressed")
		sig, err := signer.Sign(rand.Reader, message, crypto.Hash(0))
		if err != nil {
			t.Fatalf("Sign: %v", err)
		}
		verifyEd448(t, pub, message, sig, true)
	})
}

// SignEdDSA is public API and no longer the path a Signer takes, so it needs
// a test of its own rather than coverage borrowed from the Signer.
func TestSignEdDSASignsWithoutAParameter(t *testing.T) {
	cfg := testConfig(t)
	pool, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer pool.Close()

	generateEdwardsKey(t, pool, "ed25519-direct", oidEd25519)

	sess, err := pool.Acquire(t.Context())
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	defer pool.Release(sess)

	pubHandle, err := pool.FindPublicKey(sess, KeyByLabel("ed25519-direct"))
	if err != nil {
		t.Fatalf("FindPublicKey: %v", err)
	}
	pubKey, _, err := pool.ExtractEdwardsPublicKey(sess, pubHandle)
	if err != nil {
		t.Fatalf("ExtractEdwardsPublicKey: %v", err)
	}
	pub, ok := pubKey.(ed25519.PublicKey)
	if !ok {
		t.Fatalf("extracted a %T, want ed25519.PublicKey", pubKey)
	}

	priv, err := pool.FindPrivateKey(sess, KeyByLabel("ed25519-direct"))
	if err != nil {
		t.Fatalf("FindPrivateKey: %v", err)
	}

	message := []byte("signed through the pool, not the signer")
	sig, err := pool.SignEdDSA(sess, priv, message)
	if err != nil {
		t.Fatalf("SignEdDSA: %v", err)
	}
	if !ed25519.Verify(pub, message, sig) {
		t.Error("ed25519.Verify rejected a signature SignEdDSA made")
	}
}
