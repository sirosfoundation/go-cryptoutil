package cryptoutil

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"math/big"
	"strings"
	"testing"
)

// RFC 7638 section 3.1.
const rfc7638N = "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw"

func TestJWKThumbprintSpecExamples(t *testing.T) {
	cases := []struct {
		name string
		jwk  map[string]any
		want string
	}{
		{"RFC 7638 3.1 RSA", map[string]any{"kty": "RSA", "n": rfc7638N, "e": "AQAB", "alg": "RS256", "kid": "2011-04-29"}, "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"},
		{"RFC 8037 A.3 Ed25519", map[string]any{"kty": "OKP", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}, "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"},
	}
	for _, c := range cases {
		got, err := JWKThumbprint(c.jwk)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got != c.want {
			t.Errorf("%s: thumbprint %s, want %s", c.name, got, c.want)
		}
	}
}

func TestJWKThumbprintRefusesMalformed(t *testing.T) {
	x := "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
	for name, jwk := range map[string]map[string]any{
		"no kty":        {"crv": "Ed25519", "x": x},
		"unknown kty":   {"kty": "XYZ", "x": x},
		"missing x":     {"kty": "OKP", "crv": "Ed25519"},
		"x not string":  {"kty": "OKP", "crv": "Ed25519", "x": 42},
		"AKP no alg":    {"kty": "AKP", "pub": x},
		"AKP empty pub": {"kty": "AKP", "alg": "ML-DSA-44", "pub": ""},
	} {
		if _, err := JWKThumbprint(jwk); err == nil {
			t.Errorf("%s: thumbprint accepted", name)
		}
	}
}

func TestJWKsMatch(t *testing.T) {
	x := "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
	ed448 := base64.RawURLEncoding.EncodeToString(make([]byte, Ed448PublicKeySize))
	akp := map[string]any{"kty": "AKP", "alg": "ML-DSA-44", "pub": x}
	cases := []struct {
		name string
		a, b map[string]any
		want bool
	}{
		{"same OKP, other kid", map[string]any{"kty": "OKP", "crv": "Ed25519", "x": x, "kid": "1"}, map[string]any{"kty": "OKP", "crv": "Ed25519", "x": x, "kid": "2"}, true},
		{"Ed448", map[string]any{"kty": "OKP", "crv": "Ed448", "x": ed448}, map[string]any{"kty": "OKP", "crv": "Ed448", "x": ed448, "use": "sig"}, true},
		{"crv differs", map[string]any{"kty": "OKP", "crv": "Ed25519", "x": x}, map[string]any{"kty": "OKP", "crv": "X25519", "x": x}, false},
		{"AKP same", akp, map[string]any{"kty": "AKP", "alg": "ML-DSA-44", "pub": x, "kid": "k"}, true},
		{"AKP alg differs", akp, map[string]any{"kty": "AKP", "alg": "ML-DSA-65", "pub": x}, false},
		{"AKP without alg", map[string]any{"kty": "AKP", "pub": x}, map[string]any{"kty": "AKP", "pub": x}, false},
		{"EC both without x and y", map[string]any{"kty": "EC", "crv": "P-256"}, map[string]any{"kty": "EC", "crv": "P-256"}, false},
		{"oct", map[string]any{"kty": "oct", "k": x}, map[string]any{"kty": "oct", "k": x}, false},
		{"invalid UTF-8", map[string]any{"kty": "OKP", "crv": "Ed25519", "x": "\xff"}, map[string]any{"kty": "OKP", "crv": "Ed25519", "x": "\xfe"}, false},
		{"kty differs", akp, map[string]any{"kty": "OKP", "crv": "Ed25519", "x": x}, false},
	}
	for _, c := range cases {
		if got := JWKsMatch(c.a, c.b); got != c.want {
			t.Errorf("%s: JWKsMatch = %v, want %v", c.name, got, c.want)
		}
	}
}

func asAny(m map[string]string) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func TestPublicKeyJWKRoundTrip(t *testing.T) {
	ec, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	edPub, _, _ := ed25519.GenerateKey(rand.Reader)
	ed448 := make(Ed448PublicKey, Ed448PublicKeySize)
	_, _ = rand.Read(ed448)

	for name, pub := range map[string]interface{ Equal(x crypto.PublicKey) bool }{
		"P-384":   &ec.PublicKey,
		"RSA":     &rk.PublicKey,
		"Ed25519": edPub,
		"Ed448":   ed448,
	} {
		jwk, err := PublicKeyToJWK(pub)
		if err != nil {
			t.Fatalf("%s: PublicKeyToJWK: %v", name, err)
		}
		if _, err := JWKThumbprint(asAny(jwk)); err != nil {
			t.Errorf("%s: JWK has no thumbprint: %v", name, err)
		}
		back, err := ParsePublicKeyJWK(asAny(jwk))
		if err != nil {
			t.Fatalf("%s: ParsePublicKeyJWK: %v", name, err)
		}
		if !pub.Equal(back) {
			t.Errorf("%s: round trip gave a different key", name)
		}
	}
}

func TestParsePublicKeyJWKRefuses(t *testing.T) {
	short := base64.RawURLEncoding.EncodeToString(make([]byte, Ed448PublicKeySize-1))
	for name, jwk := range map[string]map[string]any{
		"Ed448 short":        {"kty": "OKP", "crv": "Ed448", "x": short},
		"Ed25519 short":      {"kty": "OKP", "crv": "Ed25519", "x": short},
		"X25519":             {"kty": "OKP", "crv": "X25519", "x": "hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo"},
		"EC off curve":       {"kty": "EC", "crv": "P-256", "x": base64.RawURLEncoding.EncodeToString(make([]byte, 32)), "y": base64.RawURLEncoding.EncodeToString(make([]byte, 32))},
		"RSA e=1":            {"kty": "RSA", "n": rfc7638N, "e": "AQ"},
		"AKP no alg":         {"kty": "AKP", "pub": short},
		"no kty":             {"x": short},
		"unknown kty":        {"kty": "XYZ"},
		"x with CRLF":        {"kty": "OKP", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcv\r\nPapiMlrwIaaPcHURo"},
		"RSA n leading zero": {"kty": "RSA", "n": "AA" + rfc7638N, "e": "AQAB"},
		"RSA e leading zero": {"kty": "RSA", "n": rfc7638N, "e": "AAEAAQ"},
		"RSA zero n":         {"kty": "RSA", "n": "AA", "e": "AQAB"},
		"RSA no n":           {"kty": "RSA", "e": "AQAB"},
		"RSA no e":           {"kty": "RSA", "n": rfc7638N},
		"EC unknown crv":     {"kty": "EC", "crv": "secp256k1", "x": short, "y": short},
		"EC short x":         {"kty": "EC", "crv": "P-384", "x": short, "y": short},
		"EC no y":            {"kty": "EC", "crv": "P-256", "x": base64.RawURLEncoding.EncodeToString(make([]byte, 32))},
		"OKP no x":           {"kty": "OKP", "crv": "Ed448"},
		"AKP no pub":         {"kty": "AKP", "alg": "ML-DSA-44"},
		"x padded":           {"kty": "OKP", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo="},
		"x std base64":       {"kty": "OKP", "crv": "Ed25519", "x": strings.ReplaceAll("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo", "_", "/")},
	} {
		if _, err := ParsePublicKeyJWK(jwk); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestPublicKeyToJWKRefuses(t *testing.T) {
	for name, pub := range map[string]crypto.PublicKey{
		"unsupported type": "not a key",
		"short Ed25519":    ed25519.PublicKey(make([]byte, 31)),
		"short Ed448":      Ed448PublicKey(make([]byte, 56)),
		"RSA nil n":        &rsa.PublicKey{E: 65537},
		"nil RSA":          (*rsa.PublicKey)(nil),
		"ECDSA no curve":   &ecdsa.PublicKey{},
		"nil ECDSA":        (*ecdsa.PublicKey)(nil),
		"RSA zero n":       &rsa.PublicKey{N: big.NewInt(0), E: 65537},
		"RSA negative n":   &rsa.PublicKey{N: big.NewInt(-35), E: 65537},
		"RSA e=0":          &rsa.PublicKey{N: big.NewInt(35), E: 0},
		"RSA negative e":   &rsa.PublicKey{N: big.NewInt(35), E: -65537},
		"P-224":            func() crypto.PublicKey { k, _ := ecdsa.GenerateKey(elliptic.P224(), rand.Reader); return &k.PublicKey }(),
	} {
		if _, err := PublicKeyToJWK(pub); err == nil {
			t.Errorf("%s: converted", name)
		}
	}
}

func TestEd448PublicKeyEqual(t *testing.T) {
	a := Ed448PublicKey(make([]byte, Ed448PublicKeySize))
	b := Ed448PublicKey(make([]byte, Ed448PublicKeySize))
	if !a.Equal(b) {
		t.Error("equal keys differ")
	}
	b[0] = 1
	if a.Equal(b) || a.Equal(ed25519.PublicKey(make([]byte, 32))) {
		t.Error("different keys equal")
	}
}

func TestJWKThumbprintOct(t *testing.T) {
	if _, err := JWKThumbprint(map[string]any{"kty": "oct", "k": "AQAB"}); err != nil {
		t.Error(err)
	}
}
