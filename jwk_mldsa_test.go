//go:build go1.27

package cryptoutil

import (
	"crypto/mldsa"
	"encoding/json"
	"os"
	"testing"
)

// testdata/rfc9964_akp.json holds the public JWKs of RFC 9964 Appendix A.1.
// The RFC gives each kid as the key's AKP thumbprint (section 6).
func rfc9964Vectors(t *testing.T) []map[string]any {
	t.Helper()
	data, err := os.ReadFile("testdata/rfc9964_akp.json")
	if err != nil {
		t.Fatal(err)
	}
	var v []map[string]any
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	if len(v) != 3 {
		t.Fatalf("got %d vectors, want 3", len(v))
	}
	return v
}

func TestAKPThumbprintRFC9964(t *testing.T) {
	for _, jwk := range rfc9964Vectors(t) {
		got, err := JWKThumbprint(jwk)
		if err != nil {
			t.Fatalf("%s: %v", jwk["alg"], err)
		}
		if got != jwk["kid"] {
			t.Errorf("%s: thumbprint %s, want kid %s", jwk["alg"], got, jwk["kid"])
		}
	}
}

func TestAKPParseAndConvertRFC9964(t *testing.T) {
	for _, jwk := range rfc9964Vectors(t) {
		pub, err := ParsePublicKeyJWK(jwk)
		if err != nil {
			t.Fatalf("%s: %v", jwk["alg"], err)
		}
		if _, ok := pub.(*mldsa.PublicKey); !ok {
			t.Fatalf("%s: parsed to %T", jwk["alg"], pub)
		}
		back, err := PublicKeyToJWK(pub)
		if err != nil {
			t.Fatalf("%s: %v", jwk["alg"], err)
		}
		if !JWKsMatch(asAny(back), jwk) {
			t.Errorf("%s: converted JWK does not match the RFC's", jwk["alg"])
		}
	}
}

func TestAKPRefuses(t *testing.T) {
	v := rfc9964Vectors(t)
	wrongAlg := map[string]any{"kty": "AKP", "alg": "ML-DSA-65", "pub": v[0]["pub"]} // a 44 key
	unknown := map[string]any{"kty": "AKP", "alg": "ML-DSA-99", "pub": v[0]["pub"]}
	for name, jwk := range map[string]map[string]any{"size for another alg": wrongAlg, "unknown alg": unknown} {
		if _, err := ParsePublicKeyJWK(jwk); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if JWKsMatch(v[0], wrongAlg) {
		t.Error("JWKs with different alg matched")
	}
}

func TestAKPNilKey(t *testing.T) {
	if _, err := PublicKeyToJWK((*mldsa.PublicKey)(nil)); err == nil {
		t.Error("nil ML-DSA key converted")
	}
}
