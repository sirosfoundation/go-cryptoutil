package cryptoutil

import (
	"crypto/ed25519"
	"sync"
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

// The RFC 9864 identifiers, asserted against the registry's own tables
// rather than against "they are the same unless OKP", which was this
// test's first and wrong shape: COSE deprecated the ECDSA numbers too.
func TestFullySpecifiedIdentifiersMatchRFC9864(t *testing.T) {
	// RFC 9864 Section 4.2.1 registers these COSE numbers; Section 4.2.2
	// marks the ones they replace Deprecated.
	wantCOSE := map[string]int{
		"P-256": -9, "P-384": -51, "P-521": -52, // ESP256, ESP384, ESP512
		"Ed25519": -19, "Ed448": -53,
		// Never polymorphic, so unchanged. RFC 9864 Section 6.1
		// registers no fully-specified RSA identifiers at all.
		"RS256": -257, "RS384": -258, "RS512": -259,
		"ML-DSA-44": -48, "ML-DSA-65": -49, "ML-DSA-87": -50,
	}
	// Section 2.1: the JOSE ECDSA names in RFC 7518 are ALREADY fully
	// specified, so they do not change. Only JOSE's EdDSA name was
	// polymorphic, and only it is replaced.
	wantJWS := map[string]string{
		"P-256": "ES256", "P-384": "ES384", "P-521": "ES512",
		"Ed25519": "Ed25519", "Ed448": "Ed448",
		"RS256": "RS256", "RS384": "RS384", "RS512": "RS512",
		"ML-DSA-44": "ML-DSA-44", "ML-DSA-65": "ML-DSA-65", "ML-DSA-87": "ML-DSA-87",
	}

	seen := 0
	for _, a := range NewAlgorithmRegistry().All {
		want, ok := wantCOSE[a.Name]
		if !ok {
			t.Errorf("%s is registered but this test does not pin it", a.Name)
			continue
		}
		seen++
		if a.COSEFullySpecified != want {
			t.Errorf("%s: fully-specified COSE %d, want %d", a.Name, a.COSEFullySpecified, want)
		}
		if a.JWSFullySpecified != wantJWS[a.Name] {
			t.Errorf("%s: fully-specified JWS %q, want %q", a.Name, a.JWSFullySpecified, wantJWS[a.Name])
		}
	}
	if seen != len(wantCOSE) {
		t.Errorf("checked %d algorithms, pinned %d", seen, len(wantCOSE))
	}
}

// The ECDSA entries are the case the first version of this got wrong: the
// JOSE name stays put while the COSE number moves, so a blanket "equal
// unless OKP" rule silently kept the deprecated -7/-35/-36.
func TestECDSAMovesItsCOSENumberButNotItsJWSName(t *testing.T) {
	for _, a := range []*Algorithm{algES256, algES384, algES512} {
		if a.JWSFullySpecified != a.JWS {
			t.Errorf("%s: JOSE name changed to %q; RFC 9864 Section 2.1 leaves it alone",
				a.Name, a.JWSFullySpecified)
		}
		if a.COSEFullySpecified == a.COSE {
			t.Errorf("%s: still emits the deprecated COSE %d as fully specified", a.Name, a.COSE)
		}
	}
	// And the replacements must be distinct from each other.
	if algES256.COSEFullySpecified == algES384.COSEFullySpecified ||
		algES384.COSEFullySpecified == algES512.COSEFullySpecified {
		t.Error("two curves share a fully-specified COSE number")
	}
}

// builtInsAtInit copies the built-in algorithms as the source literals
// declare them, during package initialization and so before any test can
// call NewAlgorithmRegistry.
//
// Reading standardAlgorithms inside the test would not do. Register's
// defaulting writes each field at most once, so the FIRST registry built
// anywhere in the package - including in an unrelated test that happens to
// run earlier - fills in anything a literal left unset, and the check then
// passes on a value it was supposed to catch missing. This snapshot is
// what makes the assertion below mean anything.
var builtInsAtInit = func() []Algorithm {
	out := make([]Algorithm, len(standardAlgorithms))
	for i, a := range standardAlgorithms {
		out[i] = *a
	}
	return out
}()

// Every built-in must arrive complete from its literal, so that Register
// never writes to a package-level pointer every registry shares.
//
// standardAlgorithms are shared pointers and NewAlgorithmRegistry may be
// called from any goroutine, so a built-in that relies on the defaulting
// turns construction into a write to shared memory - a data race, even
// though the value written is the one already there. It is a narrow
// window, since the write happens at most once, but a race nonetheless,
// and this keeps it closed.
func TestBuiltInAlgorithmsNeedNoDefaulting(t *testing.T) {
	for _, a := range builtInsAtInit {
		if a.JWSFullySpecified == "" {
			t.Errorf("%s: the literal leaves JWSFullySpecified unset, so Register writes to a shared pointer", a.Name)
		}
		if a.COSEFullySpecified == 0 {
			t.Errorf("%s: the literal leaves COSEFullySpecified unset, so Register writes to a shared pointer", a.Name)
		}
	}
}

// Run with -race: concurrent construction must not write to the shared
// algorithm structs.
func TestConcurrentRegistryConstructionIsRaceFree(t *testing.T) {
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 50 {
				if NewAlgorithmRegistry().All[0].COSEFullySpecified == 0 {
					t.Error("a fully-specified COSE number came back unset")
					return
				}
			}
		}()
	}
	wg.Wait()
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
		// A JWK kty this package has no algorithm for at all, which is
		// a different refusal from a known kty with an unknown member.
		"unknown kty":     {"kty": "oct", "k": "AQAB"},
		"missing kty":     {"crv": "Ed448"},
		"missing AKP alg": {"kty": "AKP"},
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
