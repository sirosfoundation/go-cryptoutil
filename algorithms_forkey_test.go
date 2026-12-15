package cryptoutil

import (
	"crypto/ed25519"
	"testing"
)

// An Ed448 key reaches ForKey from outside the module, so it is recognized
// by its JWK() method rather than its type - the root module must not
// import go-cryptoutil/ed448, or every consumer inherits circl.
func TestForKeyResolvesAnExternalOKPKeyByItsCurve(t *testing.T) {
	for crv, want := range map[string]*Algorithm{
		"Ed25519": algEdDSA,
		"Ed448":   algEd448,
	} {
		got, err := NewAlgorithmRegistry().ForKey(jwkKey{jwk: map[string]any{"kty": "OKP", "crv": crv}})
		if err != nil {
			t.Fatalf("%s: %v", crv, err)
		}
		if got != want {
			t.Fatalf("%s: got %s, want %s", crv, got.Name, want.Name)
		}
	}
}

// The curve is the only thing that separates them: both report the same
// JWS name, which is the whole reason RFC 9864 exists.
func TestEdwardsCurvesShareAJWSNameButNotAnIdentity(t *testing.T) {
	if algEdDSA.JWS != algEd448.JWS {
		t.Fatalf("the test's premise is gone: %q vs %q", algEdDSA.JWS, algEd448.JWS)
	}
	if algEdDSA.JWS != "EdDSA" {
		t.Errorf("RFC 8037 names both curves EdDSA, got %q", algEdDSA.JWS)
	}
	if algEdDSA.COSE != -8 || algEd448.COSE != -8 {
		t.Errorf("RFC 9053 gives both COSE -8, got %d and %d", algEdDSA.COSE, algEd448.COSE)
	}

	// The fully-specified identifiers are what tell them apart.
	if algEdDSA.JWSFullySpecified != "Ed25519" || algEdDSA.COSEFullySpecified != -19 {
		t.Errorf("Ed25519: got %q/%d, want Ed25519/-19 per RFC 9864",
			algEdDSA.JWSFullySpecified, algEdDSA.COSEFullySpecified)
	}
	if algEd448.JWSFullySpecified != "Ed448" || algEd448.COSEFullySpecified != -53 {
		t.Errorf("Ed448: got %q/%d, want Ed448/-53 per RFC 9864",
			algEd448.JWSFullySpecified, algEd448.COSEFullySpecified)
	}
	if algEdDSA.COSEFullySpecified == algEd448.COSEFullySpecified {
		t.Error("the two curves share a fully-specified COSE number, which defeats the point")
	}
}

// Every algorithm must carry a fully-specified pair. Where the ordinary
// identifiers already name one curve, the two agree; only the Edwards
// entries differ, and a new entry that forgets them would be a silent gap.
func TestEveryAlgorithmHasFullySpecifiedIdentifiers(t *testing.T) {
	for _, a := range NewAlgorithmRegistry().All {
		if a.JWSFullySpecified == "" {
			t.Errorf("%s has no fully-specified JWS name", a.Name)
		}
		if a.COSEFullySpecified == 0 {
			t.Errorf("%s has no fully-specified COSE number", a.Name)
		}
		if a.KeyType != "OKP" {
			if a.JWSFullySpecified != a.JWS || a.COSEFullySpecified != a.COSE {
				t.Errorf("%s: only the Edwards curves should differ, got %q/%d vs %q/%d",
					a.Name, a.JWSFullySpecified, a.COSEFullySpecified, a.JWS, a.COSE)
			}
		}
	}
}

// The AKP path has to work for a key from outside this module too, not
// only for *mldsa.PublicKey. A post-quantum key type that lives in its own
// module - the shape go-cryptoutil/ed448 already has, and the shape a
// hardware-backed ML-DSA key would have - reaches ForKey the same way, by
// its JWK() method, and is identified by the alg member RFC 9964 puts in an
// AKP JWK.
//
// Only the refusal was covered before, which left the success path of the
// lookup untested: a map that returned the wrong entry would not have shown.
func TestForKeyResolvesAnExternalAKPKeyByItsAlg(t *testing.T) {
	for alg, want := range map[string]*Algorithm{
		"ML-DSA-44": algMLDSA44,
		"ML-DSA-65": algMLDSA65,
		"ML-DSA-87": algMLDSA87,
	} {
		got, err := NewAlgorithmRegistry().ForKey(jwkKey{jwk: map[string]any{"kty": "AKP", "alg": alg}})
		if err != nil {
			t.Fatalf("%s: %v", alg, err)
		}
		if got != want {
			t.Fatalf("%s: got %s", alg, got.Name)
		}
		if got.KeyType != "AKP" {
			t.Errorf("%s: kty %q", alg, got.KeyType)
		}
	}
}

// An unknown curve or parameter set must refuse rather than fall through to
// some default: signing under a name that does not match the key is the
// failure this package exists to prevent.
func TestForKeyRefusesUnknownOKPAndAKP(t *testing.T) {
	reg := NewAlgorithmRegistry()
	for name, jwk := range map[string]map[string]any{
		"unknown OKP curve": {"kty": "OKP", "crv": "X25519"},
		"missing OKP curve": {"kty": "OKP"},
		"unknown AKP alg":   {"kty": "AKP", "alg": "ML-DSA-99"},
		"missing AKP alg":   {"kty": "AKP"},
	} {
		t.Run(name, func(t *testing.T) {
			if alg, err := reg.ForKey(jwkKey{jwk: jwk}); err == nil {
				t.Fatalf("accepted, as %s", alg.Name)
			}
		})
	}
}

// A JWK() that fails must surface, not be mistaken for an unsupported type.
func TestForKeyReportsAFailingJWKMethod(t *testing.T) {
	_, err := NewAlgorithmRegistry().ForKey(jwkKey{err: errBoom})
	if err == nil {
		t.Fatal("a failing JWK() was accepted")
	}
	if got := err.Error(); got == "" || !contains(got, "boom") {
		t.Errorf("the underlying error was lost: %v", err)
	}
}

// ed25519 keeps resolving by type, not through the JWK path.
func TestForKeyStillResolvesEd25519ByType(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := NewAlgorithmRegistry().ForKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	if got != algEdDSA {
		t.Errorf("got %s", got.Name)
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

type boomError struct{}

func (boomError) Error() string { return "boom" }

var errBoom = boomError{}
