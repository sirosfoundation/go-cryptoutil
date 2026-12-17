package pkcs11pool

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"strings"
	"testing"
)

// rsaSignerOfBits wraps a software RSA key in a Signer. Algorithm() reads
// only the public key, so the other fields stay zero.
func rsaSignerOfBits(t *testing.T, bits int) *Signer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatalf("generate RSA-%d: %v", bits, err)
	}
	return &Signer{publicKey: &key.PublicKey}
}

// TestRSAAlgorithmDoesNotFollowKeySize is the defect in issue #72.
//
// No specification ties the hash to the modulus: RFC 7518 section 3.3 pairs
// RS256/384/512 with the hash alone and constrains the key only to a
// 2048-bit minimum. A deployment that grew its HSM key from 2048 to 4096
// bits used to silently start naming RS512, and every relying party
// configured for RS256 refused it.
//
// 3072 and 4096 are the two sizes that used to return RS384 and RS512.
func TestRSAAlgorithmDoesNotFollowKeySize(t *testing.T) {
	for _, bits := range []int{2048, 3072, 4096} {
		t.Run(string(rune('0'+bits/1024))+"k", func(t *testing.T) {
			signer := rsaSignerOfBits(t, bits)
			if got := signer.Algorithm(); got != "RS256" {
				t.Errorf("RSA-%d: Algorithm() = %q, want RS256", bits, got)
			}
		})
	}
}

// TestWithAlgorithmNamesAnRSAKey covers the replacement for the guess: a
// deployment that wants a wider hash, or PSS, says so.
func TestWithAlgorithmNamesAnRSAKey(t *testing.T) {
	for _, alg := range []string{"RS256", "RS384", "RS512", "PS256", "PS384", "PS512"} {
		t.Run(alg, func(t *testing.T) {
			signer := rsaSignerOfBits(t, 2048)
			if err := signer.setAlgorithm(alg); err != nil {
				t.Fatalf("setAlgorithm(%q): %v", alg, err)
			}
			if got := signer.Algorithm(); got != alg {
				t.Errorf("Algorithm() = %q, want %q", got, alg)
			}
		})
	}
}

// TestWithAlgorithmRefusesAForeignAlgorithm keeps the option from naming an
// algorithm the key cannot produce. The signature would be rejected by
// every verifier, and the failure would appear at the relying party rather
// than at the deployment that misconfigured it.
func TestWithAlgorithmRefusesAForeignAlgorithm(t *testing.T) {
	for _, alg := range []string{"ES256", "EdDSA", "HS256", "none", "rs256"} {
		t.Run(alg, func(t *testing.T) {
			signer := rsaSignerOfBits(t, 2048)
			err := signer.setAlgorithm(alg)
			if err == nil {
				t.Fatalf("setAlgorithm(%q) was accepted for an RSA key", alg)
			}
			if !strings.Contains(err.Error(), alg) {
				t.Errorf("the refusal does not name %q: %v", alg, err)
			}
		})
	}
}

// TestWithAlgorithmCannotContradictAnECKey: the curve fixes the algorithm,
// so the option may confirm it but never change it.
func TestWithAlgorithmCannotContradictAnECKey(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	agreeing := &Signer{publicKey: &key.PublicKey}
	if err := agreeing.setAlgorithm("ES256"); err != nil {
		t.Fatalf("ES256 on a P-256 key was refused: %v", err)
	}
	if got := agreeing.Algorithm(); got != "ES256" {
		t.Errorf("Algorithm() = %q, want ES256", got)
	}

	for _, alg := range []string{"ES384", "RS256"} {
		contradicting := &Signer{publicKey: &key.PublicKey}
		err := contradicting.setAlgorithm(alg)
		if err == nil {
			t.Fatalf("setAlgorithm(%q) was accepted for a P-256 key", alg)
		}
		if !strings.Contains(err.Error(), "ES256") {
			t.Errorf("the refusal does not say what the key can be: %v", err)
		}
	}
}

// TestNoAlgorithmConfiguredLeavesTheKeyToSpeak pins that the option is
// optional: an empty name is not an error and does not blank the answer.
func TestNoAlgorithmConfiguredLeavesTheKeyToSpeak(t *testing.T) {
	signer := rsaSignerOfBits(t, 4096)
	if err := signer.setAlgorithm(""); err != nil {
		t.Fatalf("an empty algorithm was refused: %v", err)
	}
	if got := signer.Algorithm(); got != "RS256" {
		t.Errorf("Algorithm() = %q, want RS256", got)
	}
}
