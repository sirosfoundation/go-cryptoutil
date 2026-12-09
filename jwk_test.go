package cryptoutil

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"errors"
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
	ed448 := base64.RawURLEncoding.EncodeToString(make([]byte, 57))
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

	for name, pub := range map[string]interface{ Equal(x crypto.PublicKey) bool }{
		"P-384":   &ec.PublicKey,
		"RSA":     &rk.PublicKey,
		"Ed25519": edPub,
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
	short := base64.RawURLEncoding.EncodeToString(make([]byte, 56))
	for name, jwk := range map[string]map[string]any{
		"Ed448 (ed448 module)": {"kty": "OKP", "crv": "Ed448", "x": base64.RawURLEncoding.EncodeToString(make([]byte, 57))},
		"Ed25519 short":        {"kty": "OKP", "crv": "Ed25519", "x": short},
		"X25519":               {"kty": "OKP", "crv": "X25519", "x": "hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo"},
		"EC off curve":         {"kty": "EC", "crv": "P-256", "x": base64.RawURLEncoding.EncodeToString(make([]byte, 32)), "y": base64.RawURLEncoding.EncodeToString(make([]byte, 32))},
		"RSA e=1":              {"kty": "RSA", "n": rfc7638N, "e": "AQ"},
		"AKP no alg":           {"kty": "AKP", "pub": short},
		"no kty":               {"x": short},
		"unknown kty":          {"kty": "XYZ"},
		"x with CRLF":          {"kty": "OKP", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcv\r\nPapiMlrwIaaPcHURo"},
		"RSA n leading zero":   {"kty": "RSA", "n": "AA" + rfc7638N, "e": "AQAB"},
		"RSA e leading zero":   {"kty": "RSA", "n": rfc7638N, "e": "AAEAAQ"},
		"RSA zero n":           {"kty": "RSA", "n": "AA", "e": "AQAB"},
		"RSA no n":             {"kty": "RSA", "e": "AQAB"},
		"RSA no e":             {"kty": "RSA", "n": rfc7638N},
		"EC unknown crv":       {"kty": "EC", "crv": "secp256k1", "x": short, "y": short},
		"EC short x":           {"kty": "EC", "crv": "P-384", "x": short, "y": short},
		"EC no y":              {"kty": "EC", "crv": "P-256", "x": base64.RawURLEncoding.EncodeToString(make([]byte, 32))},
		"OKP no x":             {"kty": "OKP", "crv": "Ed448"},
		"AKP no pub":           {"kty": "AKP", "alg": "ML-DSA-44"},
		"x padded":             {"kty": "OKP", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo="},
		"x std base64":         {"kty": "OKP", "crv": "Ed25519", "x": strings.ReplaceAll("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo", "_", "/")},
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
		"JWK() error":      jwkKey{err: errors.New("not initialized")},
		"JWK() oct":        jwkKey{jwk: map[string]any{"kty": "oct", "k": "AQAB"}},
		"JWK() no x":       jwkKey{jwk: map[string]any{"kty": "OKP", "crv": "Ed448"}},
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

// jwkKey stands in for a plugin key type such as go-cryptoutil/ed448's.
type jwkKey struct {
	jwk map[string]any
	err error
}

func (k jwkKey) JWK() (map[string]any, error) { return k.jwk, k.err }

func TestPublicKeyToJWKUsesJWKMethod(t *testing.T) {
	x := base64.RawURLEncoding.EncodeToString(make([]byte, 57))
	got, err := PublicKeyToJWK(jwkKey{jwk: map[string]any{"kty": "OKP", "crv": "Ed448", "x": x, "kid": "dropped"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got["kty"] != "OKP" || got["crv"] != "Ed448" || got["x"] != x {
		t.Errorf("got %v", got)
	}
}

func TestJWKThumbprintOct(t *testing.T) {
	if _, err := JWKThumbprint(map[string]any{"kty": "oct", "k": "AQAB"}); err != nil {
		t.Error(err)
	}
}

// ecdsaKeyWithPoint builds a key from raw coordinates, which is
// deprecated and is precisely the shape the guard below must survive:
// these keys arrive decoded from credentials, not built by us.
//
//nolint:staticcheck // SA1019: constructing this shape IS the test.
func ecdsaKeyWithPoint(c elliptic.Curve, x, y *big.Int) *ecdsa.PublicKey {
	return &ecdsa.PublicKey{Curve: c, X: x, Y: y}
}

// An ECDSA key carrying a curve but no point must be refused, not
// crash the process: ECDH dereferences X and Y, so this input - which
// arrives from credentials - panicked before the guard above.
// PublicKey.Bytes panics on it too, so the nil check is not avoidable
// by moving to the non-deprecated API.
func TestECDSAKeyWithoutAPointIsRefusedNotAPanic(t *testing.T) {
	for _, tc := range []struct {
		name string
		key  *ecdsa.PublicKey
	}{
		{"no X and no Y", ecdsaKeyWithPoint(elliptic.P256(), nil, nil)},
		{"no Y", ecdsaKeyWithPoint(elliptic.P256(), big.NewInt(1), nil)},
		{"no X", ecdsaKeyWithPoint(elliptic.P256(), nil, big.NewInt(1))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("PublicKeyToJWK panicked: %v", r)
				}
			}()
			if _, err := PublicKeyToJWK(tc.key); err == nil {
				t.Fatal("expected a refusal")
			}
		})
	}

	// An off-curve point was already an error, and must stay one.
	if _, err := PublicKeyToJWK(ecdsaKeyWithPoint(elliptic.P256(), big.NewInt(1), big.NewInt(2))); err == nil {
		t.Error("an off-curve point must be refused")
	}
}
