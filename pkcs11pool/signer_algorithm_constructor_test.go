package pkcs11pool

import (
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"strings"
	"testing"

	"github.com/miekg/pkcs11"
)

// generateRSAKey puts an RSA key of the given size on the test token and
// returns its label.
func generateRSAKeyOfBits(t *testing.T, p *Pool, label string, bits int) string {
	t.Helper()

	sess, err := p.Acquire(t.Context())
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	defer p.Release(sess)

	_, _, err = p.ctx.GenerateKeyPair(sess,
		[]*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_RSA_PKCS_KEY_PAIR_GEN, nil)},
		[]*pkcs11.Attribute{
			pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PUBLIC_KEY),
			pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, pkcs11.CKK_RSA),
			pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
			pkcs11.NewAttribute(pkcs11.CKA_VERIFY, true),
			pkcs11.NewAttribute(pkcs11.CKA_MODULUS_BITS, bits),
			pkcs11.NewAttribute(pkcs11.CKA_PUBLIC_EXPONENT, []byte{1, 0, 1}),
			pkcs11.NewAttribute(pkcs11.CKA_LABEL, label),
		},
		[]*pkcs11.Attribute{
			pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PRIVATE_KEY),
			pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, pkcs11.CKK_RSA),
			pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
			pkcs11.NewAttribute(pkcs11.CKA_PRIVATE, true),
			pkcs11.NewAttribute(pkcs11.CKA_SIGN, true),
			pkcs11.NewAttribute(pkcs11.CKA_LABEL, label),
		})
	if err != nil {
		t.Fatalf("GenerateKeyPair RSA-%d: %v", bits, err)
	}
	return label
}

func newRSATestPool(t *testing.T) *Pool {
	t.Helper()
	pool, err := New(testConfig(t))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = pool.Close() })
	return pool
}

// TestNewSignerAppliesWithAlgorithm goes through the constructor rather
// than calling setAlgorithm directly: a test that reaches past NewSigner
// still passes when the options are dropped on the floor or a branch
// forgets to apply them, which is the whole mechanism WithAlgorithm is.
func TestNewSignerAppliesWithAlgorithm(t *testing.T) {
	pool := newRSATestPool(t)
	label := generateRSAKeyOfBits(t, pool, "rsa-with-algorithm", 2048)

	for _, alg := range []string{"RS256", "RS384", "RS512", "PS256", "PS384", "PS512"} {
		t.Run(alg, func(t *testing.T) {
			signer, err := NewSigner(pool, KeyByLabel(label), WithAlgorithm(alg))
			if err != nil {
				t.Fatalf("NewSigner(WithAlgorithm(%q)): %v", alg, err)
			}
			if got := signer.Algorithm(); got != alg {
				t.Errorf("Algorithm() = %q, want %q", got, alg)
			}
			if _, ok := signer.Public().(*rsa.PublicKey); !ok {
				t.Errorf("Public() = %T, want *rsa.PublicKey", signer.Public())
			}
		})
	}
}

// TestNewSignerWithoutAlgorithmLeavesTheKeyToSpeak: #72's default. The
// modulus used to pick the name, so a 4096-bit key reported RS512.
func TestNewSignerWithoutAlgorithmLeavesTheKeyToSpeak(t *testing.T) {
	pool := newRSATestPool(t)

	for _, bits := range []int{2048, 3072, 4096} {
		t.Run(algSizeName(bits), func(t *testing.T) {
			label := generateRSAKeyOfBits(t, pool, "rsa-default-"+algSizeName(bits), bits)
			signer, err := NewSigner(pool, KeyByLabel(label))
			if err != nil {
				t.Fatalf("NewSigner: %v", err)
			}
			if got := signer.Algorithm(); got != "RS256" {
				t.Errorf("RSA-%d: Algorithm() = %q, want RS256", bits, got)
			}
		})
	}
}

// TestNewSignerRefusesAnAlgorithmTheKeyCannotProduce covers the error
// propagating out of the constructor, for both key branches, rather than
// being swallowed and leaving a usable signer behind.
func TestNewSignerRefusesAnAlgorithmTheKeyCannotProduce(t *testing.T) {
	pool := newRSATestPool(t)
	rsaLabel := generateRSAKeyOfBits(t, pool, "rsa-refusals", 2048)

	for _, alg := range []string{"ES256", "EdDSA", "HS256", "rs256", "none"} {
		t.Run("rsa/"+alg, func(t *testing.T) {
			signer, err := NewSigner(pool, KeyByLabel(rsaLabel), WithAlgorithm(alg))
			if err == nil {
				t.Fatalf("NewSigner accepted %q on an RSA key, signer=%v", alg, signer)
			}
			if !strings.Contains(err.Error(), alg) {
				t.Errorf("error %q does not name the refused algorithm %q", err, alg)
			}
		})
	}

	kid, _, err := pool.GenerateECKey(context.Background(), "P-256")
	if err != nil {
		t.Fatalf("GenerateECKey: %v", err)
	}
	for _, alg := range []string{"ES384", "RS256", "PS256"} {
		t.Run("ec/"+alg, func(t *testing.T) {
			signer, err := NewSigner(pool, KeyByID([]byte(kid)), WithAlgorithm(alg))
			if err == nil {
				t.Fatalf("NewSigner accepted %q on a P-256 key, signer=%v", alg, signer)
			}
		})
	}

	// The name the curve does fix is accepted, so the refusals above are
	// not simply "every option fails".
	signer, err := NewSigner(pool, KeyByID([]byte(kid)), WithAlgorithm("ES256"))
	if err != nil {
		t.Fatalf("NewSigner(WithAlgorithm(ES256)) on a P-256 key: %v", err)
	}
	if _, ok := signer.Public().(*ecdsa.PublicKey); !ok {
		t.Errorf("Public() = %T, want *ecdsa.PublicKey", signer.Public())
	}
}

// TestNewSignerRefusesAnUndersizedRSAKey.
//
// RFC 7518 section 3.3 sets 2048 bits as the floor for RS* and PS*. PS512
// shows what the floor is protecting: it needs a 64-byte salt and a
// 1024-bit modulus holds 62, so the signer would have been built happily
// and then failed at the first Sign.
func TestNewSignerRefusesAnUndersizedRSAKey(t *testing.T) {
	pool := newRSATestPool(t)
	label := generateRSAKeyOfBits(t, pool, "rsa-undersized", 1024)

	for _, alg := range []string{"PS512", "RS256"} {
		t.Run(alg, func(t *testing.T) {
			if _, err := NewSigner(pool, KeyByLabel(label), WithAlgorithm(alg)); err == nil {
				t.Fatalf("NewSigner accepted %q on a 1024-bit RSA key", alg)
			} else if !strings.Contains(err.Error(), "2048") {
				t.Errorf("error %q does not say what the minimum is", err)
			}
		})
	}

	// Without a configured algorithm the key still works: the floor is on
	// what a deployment may ASK for, and tightening the unconfigured path
	// would break deployments this change is not about.
	if _, err := NewSigner(pool, KeyByLabel(label)); err != nil {
		t.Errorf("NewSigner with no algorithm on a 1024-bit key: %v", err)
	}
}

func algSizeName(bits int) string {
	switch bits {
	case 2048:
		return "2048"
	case 3072:
		return "3072"
	default:
		return "4096"
	}
}
