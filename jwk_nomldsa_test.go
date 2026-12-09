//go:build !go1.27

package cryptoutil

import "testing"

func TestAKPNeedsGo127(t *testing.T) {
	if _, err := ParsePublicKeyJWK(map[string]any{"kty": "AKP", "alg": "ML-DSA-44", "pub": "AQAB"}); err == nil {
		t.Error("AKP parsed without crypto/mldsa")
	}
}
