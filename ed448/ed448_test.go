package ed448

import (
	"crypto"
	"crypto/rand"
	"encoding/hex"
	"strings"
	"testing"

	circl "github.com/cloudflare/circl/sign/ed448"
)

// unhex joins the RFC's wrapped hex lines.
func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil {
		t.Fatalf("decoding the vector: %v", err)
	}
	return b
}

// The vectors from RFC 8032 Section 7.4, which are the ones with an
// EMPTY CONTEXT - the case JOSE and COSE use. Checking against the
// specification's own numbers is what says this wrapper produces the
// signature another implementation expects, rather than merely one it
// can verify itself.
func TestRFC8032Section74Vectors(t *testing.T) {
	for _, v := range []struct {
		name, secret, public, message, signature string
	}{
		{
			name: "Blank",
			secret: `6c82a562cb808d10d632be89c8513ebf
				 6c929f34ddfa8c9f63c9960ef6e348a3
				 528c8a3fcc2f044e39a3fc5b94492f8f
				 032e7549a20098f95b`,
			public: `5fd7449b59b461fd2ce787ec616ad46a
				 1da1342485a70e1f8a0ea75d80e96778
				 edf124769b46c7061bd6783df1e50f6c
				 d1fa1abeafe8256180`,
			message: ``,
			signature: `533a37f6bbe457251f023c0d88f976ae
				    2dfb504a843e34d2074fd823d41a591f
				    2b233f034f628281f2fd7a22ddd47d78
				    28c59bd0a21bfd3980ff0d2028d4b18a
				    9df63e006c5d1c2d345b925d8dc00b41
				    04852db99ac5c7cdda8530a113a0f4db
				    b61149f05a7363268c71d95808ff2e65
				    2600`,
		},
		{
			name: "1 octet",
			secret: `c4eab05d357007c632f3dbb48489924d
				 552b08fe0c353a0d4a1f00acda2c463a
				 fbea67c5e8d2877c5e3bc397a659949e
				 f8021e954e0a12274e`,
			public: `43ba28f430cdff456ae531545f7ecd0a
				 c834a55d9358c0372bfa0c6c6798c086
				 6aea01eb00742802b8438ea4cb82169c
				 235160627b4c3a9480`,
			message: `03`,
			signature: `26b8f91727bd62897af15e41eb43c377
				    efb9c610d48f2335cb0bd0087810f435
				    2541b143c4b981b7e18f62de8ccdf633
				    fc1bf037ab7cd779805e0dbcc0aae1cb
				    cee1afb2e027df36bc04dcecbf154336
				    c19f0af7e0a6472905e799f1953d2a0f
				    f3348ab21aa4adafd1d234441cf807c0
				    3a00`,
		},
	} {
		t.Run(v.name, func(t *testing.T) {
			seed := unhex(t, v.secret)
			wantPub := unhex(t, v.public)
			message := unhex(t, v.message)
			wantSig := unhex(t, v.signature)

			priv, err := NewPrivateKeyFromSeed(seed)
			if err != nil {
				t.Fatalf("NewPrivateKeyFromSeed: %v", err)
			}

			pub, ok := priv.Public().(PublicKey)
			if !ok {
				t.Fatalf("Public() returned %T", priv.Public())
			}
			if got := pub.Bytes(); hex.EncodeToString(got) != hex.EncodeToString(wantPub) {
				t.Errorf("public key\n got %x\nwant %x", got, wantPub)
			}

			sig, err := priv.Sign(nil, message, crypto.Hash(0))
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			if hex.EncodeToString(sig) != hex.EncodeToString(wantSig) {
				t.Errorf("signature\n got %x\nwant %x", sig, wantSig)
			}

			if err := Verify(pub, message, wantSig); err != nil {
				t.Errorf("the RFC's own signature must verify: %v", err)
			}
		})
	}
}

// A wrong-length key or signature is REFUSED and never reaches the
// curve code. circl's PublicKey is a []byte, so without these checks a
// slice of any length carries the type - the shape of bug that made
// ed25519.Verify panic on an Ed448-sized key elsewhere in the stack.
func TestMalformedInputsAreRefusedNotVerified(t *testing.T) {
	pub, priv, err := GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	sig, err := priv.Sign(nil, []byte("message"), crypto.Hash(0))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	for _, size := range []int{0, 1, 32, 56, 58, 114} {
		if _, err := NewPublicKey(make([]byte, size)); err == nil {
			t.Errorf("a %d-byte public key must be refused", size)
		}
	}
	for _, size := range []int{0, 1, 57, 113, 115} {
		if err := Verify(pub, []byte("message"), make([]byte, size)); err == nil {
			t.Errorf("a %d-byte signature must be refused", size)
		}
	}
	if err := Verify(PublicKey{}, []byte("message"), sig); err == nil {
		t.Error("an uninitialised key must be refused, not used to verify")
	}
	if _, err := NewPrivateKeyFromSeed(make([]byte, 56)); err == nil {
		t.Error("a 56-byte seed must be refused")
	}
	if _, err := (PrivateKey{}).Sign(nil, []byte("m"), crypto.Hash(0)); err == nil {
		t.Error("an uninitialised private key must not sign")
	}
}

// Ed448ph is a DIFFERENT ALGORITHM over the same message, and a
// context is domain separation the caller asked for. Either request
// gets an error rather than a pure, empty-context signature.
//
// circl's SignerOptions reports crypto.Hash(0) for Ed448ph AND for a
// non-empty context, so a guard that only consults HashFunc() lets
// both through and answers a different request than was made. That is
// what these cases pin.
func TestAPrehashIsRefusedRatherThanSubstituted(t *testing.T) {
	_, priv, err := GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	for _, h := range []crypto.Hash{crypto.SHA256, crypto.SHA512, crypto.SHA3_256} {
		if _, err := priv.Sign(nil, []byte("message"), h); err == nil {
			t.Errorf("signing with %s must be refused", h)
		}
	}

	for name, opts := range map[string]crypto.SignerOpts{
		"Ed448ph":                   circl.SignerOptions{Scheme: circl.ED448Ph},
		"Ed448ph with a context":    circl.SignerOptions{Scheme: circl.ED448Ph, Context: "ctx"},
		"pure Ed448 with a context": circl.SignerOptions{Scheme: circl.ED448, Context: "ctx"},
		"pure Ed448, empty context": circl.SignerOptions{Scheme: circl.ED448},
	} {
		if opts.HashFunc() != crypto.Hash(0) {
			t.Fatalf("%s: this case is only meaningful while HashFunc() reports 0, got %v", name, opts.HashFunc())
		}
		if _, err := priv.Sign(nil, []byte("message"), opts); err == nil {
			t.Errorf("%s must be refused, not answered with a pure empty-context signature", name)
		}
	}

	if _, err := priv.Sign(nil, []byte("message"), crypto.Hash(0)); err != nil {
		t.Errorf("pure Ed448 must still sign: %v", err)
	}
	if _, err := priv.Sign(nil, []byte("message"), nil); err != nil {
		t.Errorf("a nil opts must still sign: %v", err)
	}
}

// circl's Seed slices the key to 57 bytes, which panics on the zero
// value. Public and Sign already handled that state; this did not.
func TestSeedOfAnUninitialisedKeyIsNilNotAPanic(t *testing.T) {
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("Seed must not panic on a zero key, got %v", r)
		}
	}()
	if seed := (PrivateKey{}).Seed(); seed != nil {
		t.Errorf("expected nil, got %d bytes", len(seed))
	}
}

func TestSignatureDoesNotVerifyForAnotherMessageOrKey(t *testing.T) {
	pub, priv, err := GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	otherPub, _, err := GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	sig, err := priv.Sign(nil, []byte("message"), crypto.Hash(0))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	if err := Verify(pub, []byte("message"), sig); err != nil {
		t.Fatalf("the signature must verify for its own message: %v", err)
	}
	if err := Verify(pub, []byte("another message"), sig); err == nil {
		t.Error("a signature must not verify for another message")
	}
	if err := Verify(otherPub, []byte("message"), sig); err == nil {
		t.Error("a signature must not verify under another key")
	}
}

func TestJWKRoundTrip(t *testing.T) {
	pub, _, err := GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	jwk, err := pub.JWK()
	if err != nil {
		t.Fatalf("JWK: %v", err)
	}
	if jwk["kty"] != "OKP" || jwk["crv"] != "Ed448" {
		t.Errorf("JWK must be an OKP Ed448 key, got kty=%v crv=%v", jwk["kty"], jwk["crv"])
	}

	parsed, err := ParseJWK(jwk)
	if err != nil {
		t.Fatalf("ParseJWK: %v", err)
	}
	if !parsed.Equal(pub) {
		t.Error("the parsed key must equal the original")
	}
}

// OKP carries Ed25519, X25519 and X448 as well, and their key
// material is a bare byte string too. Without the crv check a key for
// one algorithm would be read as a key for another; X448's is even
// the same 56-ish size.
func TestParseJWKRefusesAnotherOKPCurve(t *testing.T) {
	pub, _, err := GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	good, err := pub.JWK()
	if err != nil {
		t.Fatalf("JWK: %v", err)
	}

	for name, jwk := range map[string]map[string]any{
		"Ed25519":      {"kty": "OKP", "crv": "Ed25519", "x": good["x"]},
		"X448":         {"kty": "OKP", "crv": "X448", "x": good["x"]},
		"no crv":       {"kty": "OKP", "x": good["x"]},
		"an EC key":    {"kty": "EC", "crv": "Ed448", "x": good["x"]},
		"no x":         {"kty": "OKP", "crv": "Ed448"},
		"x not base64": {"kty": "OKP", "crv": "Ed448", "x": "not base64url!!"},
	} {
		if _, err := ParseJWK(jwk); err == nil {
			t.Errorf("%s must be refused", name)
		}
	}
}

// The fully-specified identifiers, checked against RFC 9864 so a
// typo cannot quietly become the wire value.
func TestIdentifiersAreTheFullySpecifiedOnes(t *testing.T) {
	if Alg != "Ed448" || COSEAlg != -53 {
		t.Errorf("RFC 9864 registers Ed448 as alg %q and COSE %d; got %q and %d", "Ed448", -53, Alg, COSEAlg)
	}
	if EdDSA != "EdDSA" || COSEAlgEdDSA != -8 {
		t.Errorf("the polymorphic pair is EdDSA/-8; got %q and %d", EdDSA, COSEAlgEdDSA)
	}
	if COSEAlg == COSEAlgEdDSA {
		t.Error("the fully-specified identifier must differ from the polymorphic one")
	}
}

// A zero public key must not render as a JWK. Without the guard it
// emits map[crv:Ed448 kty:OKP x:] - correct headers and an EMPTY x -
// which reads as an Ed448 key until someone tries to verify with it.
func TestAZeroPublicKeyHasNoJWK(t *testing.T) {
	if jwk, err := (PublicKey{}).JWK(); err == nil {
		t.Fatalf("a zero key produced a JWK: %v", jwk)
	}

	// A real key still renders, so the refusal is about the zero
	// value and not about JWK() being broken.
	pub, _, err := GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwk, err := pub.JWK()
	if err != nil {
		t.Fatalf("a real key must render: %v", err)
	}
	if jwk["crv"] != JWKCurveName || jwk["kty"] != JWKKeyType {
		t.Errorf("unexpected JWK header: %v", jwk)
	}
}

// Seed round-trips: the seed of a generated key rebuilds the same
// key. This is the accessor that used to panic on a zero value.
func TestSeedRebuildsTheSameKey(t *testing.T) {
	pub, priv, err := GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	seed := priv.Seed()
	if len(seed) != SeedSize {
		t.Fatalf("a seed is %d bytes, got %d", SeedSize, len(seed))
	}

	again, err := NewPrivateKeyFromSeed(seed)
	if err != nil {
		t.Fatalf("NewPrivateKeyFromSeed: %v", err)
	}
	rebuilt, ok := again.Public().(PublicKey)
	if !ok {
		t.Fatalf("Public() returned %T", again.Public())
	}
	if !rebuilt.Equal(pub) {
		t.Error("the seed rebuilt a different key")
	}

	// Mutating the returned seed must not reach the key.
	seed[0] ^= 0xff
	if s2 := priv.Seed(); s2[0] == seed[0] {
		t.Error("Seed returns the key's own buffer, not a copy")
	}
}
