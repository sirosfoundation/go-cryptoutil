// Tests for the input guards added after this package moved here from vc.
// They live apart from suite_test.go so that file stays byte-identical to
// the one the package was moved with.
package jcs

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"

	"github.com/multiformats/go-multibase"
)

func testKeys(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	return pub, priv
}

func signOpts() *SignOptions {
	return &SignOptions{
		VerificationMethod: "did:example:1#key-1",
		ProofPurpose:       "assertionMethod",
	}
}

// A seed is 32 bytes and a private key 64. Casting a seed to a private key
// used to reach ed25519.Sign, which panics on a key of the wrong length.
func TestSignRefusesAPrivateKeyOfTheWrongLength(t *testing.T) {
	_, priv := testKeys(t)
	doc := map[string]any{"hello": "world"}

	for name, key := range map[string]ed25519.PrivateKey{
		"seed-sized": ed25519.PrivateKey(priv.Seed()),
		"empty":      {},
		"one byte":   {0x01},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := NewSuite().Sign(doc, key, signOpts())
			if err == nil {
				t.Fatal("Sign accepted a private key of the wrong length")
			}
			if !strings.Contains(err.Error(), "private key is") {
				t.Fatalf("want a private-key length error, got %v", err)
			}
		})
	}
}

// ed25519.PublicKey{} is not nil, so the nil check alone let it through to
// ed25519.Verify, which panics on a key of the wrong length.
func TestVerifyRefusesAPublicKeyOfTheWrongLength(t *testing.T) {
	_, priv := testKeys(t)
	signed, err := NewSuite().Sign(map[string]any{"hello": "world"}, priv, signOpts())
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	for name, key := range map[string]ed25519.PublicKey{
		"empty":      {},
		"one byte":   {0x01},
		"too long":   make([]byte, ed25519.PublicKeySize+1),
		"seed-sized": make([]byte, ed25519.PublicKeySize-1),
	} {
		t.Run(name, func(t *testing.T) {
			err := NewSuite().Verify(signed, key)
			if err == nil {
				t.Fatal("Verify accepted a public key of the wrong length")
			}
			if !strings.Contains(err.Error(), "public key is") {
				t.Fatalf("want a public-key length error, got %v", err)
			}
		})
	}
}

// A document that signs must verify unchanged. Two JSON nulls in @context
// used to compare unequal, so this round trip failed at its own proof.
func TestANullContextEntrySurvivesItsOwnRoundTrip(t *testing.T) {
	pub, priv := testKeys(t)
	doc := map[string]any{
		"@context": []any{"https://www.w3.org/ns/credentials/v2", nil},
		"hello":    "world",
	}

	signed, err := NewSuite().Sign(doc, priv, signOpts())
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := NewSuite().Verify(signed, pub); err != nil {
		t.Fatalf("Verify rejected the document it just signed: %v", err)
	}
}

// A proof over "@context": null used to normalize to a zero-length prefix
// that every document context starts with, and validateContext then wrote
// null back over the document's context before hashing. So a document whose
// context had been replaced wholesale still verified under the old proof.
func TestAReplacedContextDoesNotVerifyAgainstANullContextProof(t *testing.T) {
	pub, priv := testKeys(t)

	// A Go nil is only one way to hold a JSON null: a typed nil slice is not
	// == nil, yet it marshals to null and hashes as null, so each of these
	// reaches verification as a null context and must be guarded alike.
	for name, nullCtx := range map[string]any{
		"untyped nil":   nil,
		"[]any(nil)":    []any(nil),
		"[]string(nil)": []string(nil),
	} {
		t.Run(name, func(t *testing.T) {
			signed, err := NewSuite().Sign(map[string]any{"@context": nullCtx, "hello": "world"}, priv, signOpts())
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			if err := NewSuite().Verify(signed, pub); err != nil {
				t.Fatalf("Verify rejected the document it just signed: %v", err)
			}

			altered := map[string]any{}
			for k, v := range signed {
				altered[k] = v
			}
			altered[keyContext] = []any{"https://attacker.example/evil/v1"}

			if err := NewSuite().Verify(altered, pub); err == nil {
				t.Fatal("Verify accepted a document whose @context was replaced after signing")
			}
		})
	}
}

// toMap returns a map[string]any unchanged, so an inline context the caller
// wrote as map[string]string reaches verification with that concrete type.
// Asserting map[string]any on it rejected a document nobody had altered.
func TestATypedInlineContextSurvivesItsOwnRoundTrip(t *testing.T) {
	pub, priv := testKeys(t)
	doc := map[string]any{
		"@context": []any{map[string]string{"@vocab": "https://example.com/"}},
		"hello":    "world",
	}

	signed, err := NewSuite().Sign(doc, priv, signOpts())
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := NewSuite().Verify(signed, pub); err != nil {
		t.Fatalf("Verify rejected the document it just signed: %v", err)
	}
}

// eddsa-jcs-2022 fixes proofValue at base58-btc, and the W3C vectors carry
// it. multibase.Decode accepts every encoding it knows, so the encoding it
// reports has to be checked or one signature gains many valid spellings and
// a conforming verifier refuses what this one accepts.
func TestVerifyRefusesAProofValueThatIsNotBase58BTC(t *testing.T) {
	pub, priv := testKeys(t)
	signed, err := NewSuite().Sign(map[string]any{"hello": "world"}, priv, signOpts())
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := NewSuite().Verify(signed, pub); err != nil {
		t.Fatalf("Verify rejected the document it just signed: %v", err)
	}

	proof, ok := signed[keyProof].(map[string]any)
	if !ok {
		t.Fatalf("proof is %T, want map[string]any", signed[keyProof])
	}
	encoding, sig, err := multibase.Decode(proof[keyProofValue].(string))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if encoding != multibase.Base58BTC {
		t.Fatalf("Sign emitted multibase %q, want base58-btc", string(rune(encoding)))
	}

	for name, enc := range map[string]multibase.Encoding{
		"base64url": multibase.Base64url,
		"base16":    multibase.Base16,
		"base32":    multibase.Base32,
	} {
		t.Run(name, func(t *testing.T) {
			reencoded, err := multibase.Encode(enc, sig)
			if err != nil {
				t.Fatalf("Encode: %v", err)
			}
			altered := map[string]any{}
			for k, v := range signed {
				altered[k] = v
			}
			altProof := map[string]any{}
			for k, v := range proof {
				altProof[k] = v
			}
			altProof[keyProofValue] = reencoded
			altered[keyProof] = altProof

			if err := NewSuite().Verify(altered, pub); err == nil {
				t.Fatalf("Verify accepted a proofValue re-encoded as %s", name)
			}
		})
	}
}
