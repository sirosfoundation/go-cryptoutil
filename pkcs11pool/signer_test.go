package pkcs11pool

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"math/big"
	"testing"
)

// newTestSignerForKey wraps a software-generated key in a Signer, so the
// algorithm mapping is testable without a PKCS#11 token. Algorithm() only
// reads the public key, so the other Signer fields stay zero.
func newTestSignerForKey(t *testing.T, curve elliptic.Curve) *Signer {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatalf("generate %s key: %v", curve.Params().Name, err)
	}
	return &Signer{publicKey: &key.PublicKey}
}

// The JWS algorithm follows the curve's identity, not its bit size:
// P-256 → ES256, P-384 → ES384, P-521 → ES512.
func TestSignerAlgorithmByCurveIdentity(t *testing.T) {
	for _, tt := range []struct {
		curve elliptic.Curve
		want  string
	}{
		{elliptic.P256(), "ES256"},
		{elliptic.P384(), "ES384"},
		{elliptic.P521(), "ES512"},
	} {
		t.Run(tt.curve.Params().Name, func(t *testing.T) {
			signer := newTestSignerForKey(t, tt.curve)
			if got := signer.Algorithm(); got != tt.want {
				t.Errorf("Algorithm() = %q, want %q", got, tt.want)
			}
		})
	}
}

// stubCurve is a minimal elliptic.Curve carrying arbitrary parameters, used
// to give an ecdsa.PublicKey a curve that is not one of the three NIST
// curves. Only Params() matters to Algorithm().
type stubCurve struct{ params *elliptic.CurveParams }

func (c stubCurve) Params() *elliptic.CurveParams { return c.params }

func (c stubCurve) IsOnCurve(_, _ *big.Int) bool { return true }

func (c stubCurve) Add(_, _, _, _ *big.Int) (*big.Int, *big.Int) {
	return new(big.Int), new(big.Int)
}

func (c stubCurve) Double(_, _ *big.Int) (*big.Int, *big.Int) {
	return new(big.Int), new(big.Int)
}

func (c stubCurve) ScalarMult(_, _ *big.Int, _ []byte) (*big.Int, *big.Int) {
	return new(big.Int), new(big.Int)
}

func (c stubCurve) ScalarBaseMult(_ []byte) (*big.Int, *big.Int) {
	return new(big.Int), new(big.Int)
}

// An unknown curve is refused: Algorithm() returns "", never a JWS name
// invented from the bit size. brainpoolP256r1 and brainpoolP384r1 are the
// curves parseCurve may one day accept — before this fix a 256-bit curve was
// silently labeled ES256 and a 384-bit one ES384. They stay refused until
// they get labels of their own, which will be the registry's ESB*
// identifiers (ESB256/ESB320/ESB384/ESB512, go-zk-circuits#49's vocabulary),
// added as explicit cases — never an ES* name guessed from the size.
func TestSignerAlgorithmRefusesUnknownCurve(t *testing.T) {
	for _, tt := range []struct {
		name  string
		curve elliptic.Curve
	}{
		{"brainpoolP256r1", stubCurve{&elliptic.CurveParams{Name: "brainpoolP256r1", BitSize: 256}}},
		{"brainpoolP384r1", stubCurve{&elliptic.CurveParams{Name: "brainpoolP384r1", BitSize: 384}}},
		{"brainpoolP512r1", stubCurve{&elliptic.CurveParams{Name: "brainpoolP512r1", BitSize: 512}}},
		{"unnamed curve", stubCurve{&elliptic.CurveParams{BitSize: 256}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// Algorithm() reads only the curve, so the stub key needs no
			// coordinates.
			signer := &Signer{publicKey: &ecdsa.PublicKey{Curve: tt.curve}}
			if got := signer.Algorithm(); got != "" {
				t.Errorf("Algorithm() = %q, want \"\" (refused)", got)
			}
		})
	}
}

// A key type with no JWS mapping is refused the same way, with "".
func TestSignerAlgorithmRefusesUnsupportedKeyType(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer := &Signer{publicKey: pub}
	if got := signer.Algorithm(); got != "" {
		t.Errorf("Algorithm() = %q, want \"\" (refused)", got)
	}
}
