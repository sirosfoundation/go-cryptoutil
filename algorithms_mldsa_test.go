//go:build go1.27

package cryptoutil

import (
	"crypto/mldsa"
	"testing"
)

// Each parameter set must resolve to its own algorithm. Getting this wrong
// means signing under a name that does not match the key, which no verifier
// can detect as anything but a bad signature.
func TestForKeyResolvesEveryMLDSAParameterSet(t *testing.T) {
	for _, tc := range []struct {
		params mldsa.Parameters
		want   *Algorithm
		cose   int
	}{
		{mldsa.MLDSA44(), algMLDSA44, -48},
		{mldsa.MLDSA65(), algMLDSA65, -49},
		{mldsa.MLDSA87(), algMLDSA87, -50},
	} {
		priv, err := mldsa.GenerateKey(tc.params)
		if err != nil {
			t.Skipf("this build cannot generate ML-DSA keys: %v", err)
		}

		got, err := NewAlgorithmRegistry().ForKey(priv.PublicKey())
		if err != nil {
			t.Fatalf("%s: %v", tc.want.Name, err)
		}
		if got != tc.want {
			t.Fatalf("got %s, want %s", got.Name, tc.want.Name)
		}
		if got.COSE != tc.cose {
			t.Errorf("%s: COSE %d, want %d per RFC 9964", got.Name, got.COSE, tc.cose)
		}
		if got.KeyType != "AKP" {
			t.Errorf("%s: kty %q, want AKP", got.Name, got.KeyType)
		}
		// ML-DSA hashes the message itself, so there is no pre-hash to
		// name - the same reason EdDSA carries no hash.
		if got.Hash != 0 {
			t.Errorf("%s: Hash %v, want none", got.Name, got.Hash)
		}
	}
}

// The three must not collapse onto one entry.
func TestMLDSAParameterSetsAreDistinct(t *testing.T) {
	seen := map[string]bool{}
	for _, a := range []*Algorithm{algMLDSA44, algMLDSA65, algMLDSA87} {
		if seen[a.Name] {
			t.Fatalf("duplicate %s", a.Name)
		}
		seen[a.Name] = true
	}
	if algMLDSA44.COSE == algMLDSA65.COSE || algMLDSA65.COSE == algMLDSA87.COSE {
		t.Error("parameter sets share a COSE number")
	}
}

// A nil *mldsa.PublicKey must refuse rather than panic.
func TestForKeyRefusesANilMLDSAKey(t *testing.T) {
	var nilKey *mldsa.PublicKey
	if _, err := NewAlgorithmRegistry().ForKey(nilKey); err == nil {
		t.Fatal("a nil ML-DSA key was accepted")
	}
}
