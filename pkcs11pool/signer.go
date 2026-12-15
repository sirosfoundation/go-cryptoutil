package pkcs11pool

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"fmt"
	"io"

	"github.com/miekg/pkcs11"
)

// Signer implements crypto.Signer backed by a pooled PKCS#11 session.
// It checks out a session from the pool for each Sign call and returns it
// after use, allowing concurrent signing across multiple goroutines.
type Signer struct {
	pool      *Pool
	sel       KeySelector
	publicKey crypto.PublicKey
	keyType   uint
}

// NewSigner creates a crypto.Signer for the key identified by sel.
// It resolves the public key once during construction.
func NewSigner(pool *Pool, sel KeySelector) (*Signer, error) {
	session, err := pool.Acquire(context.Background())
	if err != nil {
		return nil, fmt.Errorf("pkcs11pool: signer acquire: %w", err)
	}
	defer pool.Release(session)

	pubHandle, err := pool.FindPublicKey(session, sel)
	if err != nil {
		return nil, err
	}

	kt, err := pool.KeyType(session, pubHandle)
	if err != nil {
		return nil, err
	}

	pubKey, err := pool.ExtractPublicKey(session, pubHandle)
	if err != nil {
		return nil, err
	}

	return &Signer{
		pool:      pool,
		sel:       sel,
		publicKey: pubKey,
		keyType:   kt,
	}, nil
}

// Public returns the public key.
func (s *Signer) Public() crypto.PublicKey {
	return s.publicKey
}

// Sign implements crypto.Signer. It checks out a session from the pool,
// signs the digest, and returns the session. On failure, it attempts
// session recovery and retries once.
func (s *Signer) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	// Build the block to sign BEFORE taking a session.
	//
	// A refused hash, PSS options or a wrong-length digest is a fault in the
	// request, not in the session. Discovering it after checkout would send
	// it down the recovery path below: a healthy session closed and replaced,
	// a fresh login, and a retry of something that cannot succeed either
	// time. In a pool that is session churn caused by a bad caller.
	block := digest
	if s.keyType == pkcs11.CKK_RSA {
		// CKM_RSA_PKCS pads and nothing else, so the DigestInfo is built
		// here. Without it the token signs a bare digest and the result,
		// though well-formed, verifies nowhere.
		wrapped, err := pkcs1v15DigestInfo(digest, opts)
		if err != nil {
			return nil, err
		}
		block = wrapped
	}

	session, err := s.pool.Acquire(context.Background())
	if err != nil {
		return nil, fmt.Errorf("pkcs11pool: acquire: %w", err)
	}

	sig, err := s.signWith(session, block)
	if err != nil {
		// Attempt session recovery and retry.
		newSession, recoverErr := s.pool.RecoverSession(session)
		if recoverErr != nil {
			// Recovery failed to open a replacement. Return the broken session
			// to the pool so the pool slot is not permanently lost — the next
			// caller will trigger a new recovery attempt and replace it.
			s.pool.Release(session)
			return nil, fmt.Errorf("pkcs11pool: sign failed and recovery failed: sign=%w, recover=%w", err, recoverErr)
		}
		session = newSession
		sig, err = s.signWith(session, block)
		if err != nil {
			s.pool.Release(session)
			return nil, err
		}
	}
	s.pool.Release(session)
	return sig, nil
}

// Algorithm returns the JWS algorithm name for this key (e.g. "ES256", "RS256").
//
// For EC keys the algorithm follows the curve's named identity — P-256
// (secp256r1) → "ES256", P-384 (secp384r1) → "ES384", P-521 (secp521r1) →
// "ES512" — never its bit size. Any other curve (a Brainpool curve, should
// parseCurve ever accept one, or a curve with no name at all) has no JWS
// algorithm, so the method refuses by returning "", exactly like the
// unsupported-key-type case. Callers must treat "" as a refusal, not as a
// default.
func (s *Signer) Algorithm() string {
	switch pub := s.publicKey.(type) {
	case *ecdsa.PublicKey:
		if pub.Curve == nil {
			return ""
		}
		switch pub.Curve.Params().Name {
		case "P-256": // secp256r1
			return "ES256"
		case "P-384": // secp384r1
			return "ES384"
		case "P-521": // secp521r1
			return "ES512"
		default:
			// An unnamed curve has no JWS algorithm. Refuse rather than
			// guess one from the bit size.
			return ""
		}
	case *rsa.PublicKey:
		bits := pub.N.BitLen()
		switch {
		case bits >= 4096:
			return "RS512"
		case bits >= 3072:
			return "RS384"
		default:
			return "RS256"
		}
	default:
		return ""
	}
}

// signWith signs a block already prepared by Sign: the raw digest for EC, the
// DigestInfo for RSA. Every error it can return is a session fault, which is
// what makes Sign's recover-and-retry safe.
func (s *Signer) signWith(session pkcs11.SessionHandle, block []byte) ([]byte, error) {
	privHandle, err := s.pool.FindPrivateKey(session, s.sel)
	if err != nil {
		return nil, err
	}

	switch s.keyType {
	case pkcs11.CKK_EC:
		// The signer knows its curve, so the raw-versus-DER decision is exact.
		if pub, ok := s.publicKey.(*ecdsa.PublicKey); ok {
			return s.pool.SignECDSAForCurve(session, privHandle, block, pub.Curve)
		}
		return s.pool.SignECDSA(session, privHandle, block)
	case pkcs11.CKK_RSA:
		return s.pool.SignRSAPKCS(session, privHandle, block)
	default:
		return nil, fmt.Errorf("pkcs11pool: unsupported key type for signing: %d", s.keyType)
	}
}

// Ensure Signer implements crypto.Signer at compile time.
var _ crypto.Signer = (*Signer)(nil)
