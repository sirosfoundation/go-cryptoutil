package pkcs11pool

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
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
	// edCurve is set only for CKK_EC_EDWARDS keys. Ed448 public keys come
	// back as raw bytes, which carry no curve of their own, so the curve is
	// remembered here rather than guessed from the length later.
	edCurve edwardsCurve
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

	if kt == ckkECEdwards {
		pubKey, curve, err := pool.ExtractEdwardsPublicKey(session, pubHandle)
		if err != nil {
			return nil, err
		}
		return &Signer{pool: pool, sel: sel, publicKey: pubKey, keyType: kt, edCurve: curve}, nil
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
	block, mech, err := s.prepare(digest, opts)
	if err != nil {
		return nil, err
	}

	session, err := s.pool.Acquire(context.Background())
	if err != nil {
		return nil, fmt.Errorf("pkcs11pool: acquire: %w", err)
	}

	sig, err := s.signWith(session, block, mech)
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
		sig, err = s.signWith(session, block, mech)
		if err != nil {
			s.pool.Release(session)
			return nil, err
		}
	}
	s.pool.Release(session)
	return sig, nil
}

// Algorithm returns the JWS algorithm name for this key (e.g. "ES256",
// "RS256", "EdDSA").
//
// It names what the KEY is, which for RSA is not the whole story: RS256 and
// PS256 share one key, and which of them a signature uses is decided by the
// opts passed to Sign, not here. A caller that wants PSS passes
// *rsa.PSSOptions and names PS256/PS384/PS512 itself.
//
// For EC keys the algorithm follows the curve's named identity — P-256
// (secp256r1) → "ES256", P-384 (secp384r1) → "ES384", P-521 (secp521r1) →
// "ES512" — never its bit size. Any other curve (a Brainpool curve, should
// parseCurve ever accept one, or a curve with no name at all) has no JWS
// algorithm, so the method refuses by returning "", exactly like the
// unsupported-key-type case. Callers must treat "" as a refusal, not as a
// default.
func (s *Signer) Algorithm() string {
	// Edwards keys are named by the curve recorded when the signer was
	// built: an Ed448 public key arrives as raw bytes and carries no Go type
	// to switch on. RFC 8037 section 3.1 gives both curves the one algorithm
	// name "EdDSA" - the curve travels in the key's "crv", not in "alg".
	if s.keyType == ckkECEdwards {
		switch s.edCurve {
		case edwardsEd25519, edwardsEd448:
			return "EdDSA"
		default:
			// A curve the extractor never confirmed. Refuse, as below.
			return ""
		}
	}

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

// prepare turns the caller's request into the block to sign and the mechanism
// to sign it under, BEFORE any session is taken.
//
// A refused hash, bad PSS options or a wrong-length digest is a fault in the
// request, not in the session. Discovering it after checkout would send it
// down Sign's recovery path: a healthy session closed and replaced, a fresh
// login, and a retry of something that cannot succeed either time. In a pool
// that is session churn caused by a bad caller.
func (s *Signer) prepare(digest []byte, opts crypto.SignerOpts) ([]byte, []*pkcs11.Mechanism, error) {
	switch s.keyType {
	case pkcs11.CKK_EC:
		// The ECDSA path keeps its own helper, which also knows how to turn
		// the token's raw r||s into the DER a Go verifier expects.
		return digest, nil, nil

	case ckkECEdwards:
		// Ed448 needs a CK_EDDSA_PARAMS that miekg/pkcs11 v1.1.2 cannot
		// build. Refusing here, before a session is taken, is the whole
		// point: a token that enforces the parameter would fail the Sign
		// instead, and Sign reads a failure as a broken session - closing a
		// healthy one, logging in again, and retrying something that cannot
		// succeed either time. See issue #73.
		if s.edCurve != edwardsEd25519 {
			return nil, nil, fmt.Errorf("pkcs11pool: signing with %s is not supported yet: CKM_EDDSA needs CK_EDDSA_PARAMS, which miekg/pkcs11 cannot build", s.edCurve)
		}
		// PureEdDSA hashes the message itself (RFC 8032 section 4), which is
		// why crypto.Signer implementations for Ed25519 are called with
		// crypto.Hash(0). A caller that pre-hashed would have this sign the
		// digest as if it were the message, producing a signature that
		// verifies nowhere - so refuse rather than sign the wrong thing.
		if opts != nil && opts.HashFunc() != crypto.Hash(0) {
			return nil, nil, fmt.Errorf("pkcs11pool: EdDSA signs the message, not a %v digest: pass crypto.Hash(0)", opts.HashFunc())
		}
		// ed25519.Options reports HashFunc() == 0 for Ed25519ctx as well as
		// for pure Ed25519, so the check above lets a context through. The
		// context changes what gets signed (RFC 8032 section 5.1), and this
		// mechanism call does not carry one, so honouring the request is
		// impossible and ignoring it would hand back a plain signature that
		// fails to verify under the options the caller asked for.
		if ed, ok := opts.(*ed25519.Options); ok && ed.Context != "" {
			return nil, nil, fmt.Errorf("pkcs11pool: Ed25519ctx is not supported: a context cannot be passed to CKM_EDDSA here")
		}
		return digest, nil, nil

	case pkcs11.CKK_RSA:
		if pss, ok := opts.(*rsa.PSSOptions); ok {
			// CKM_RSA_PKCS_PSS takes the bare digest; the hash travels in
			// the mechanism parameters instead of a DigestInfo. The key's
			// size goes along because a salt too large for the modulus is a
			// bad request, and it has to be caught here rather than by the
			// token, whose refusal Sign would read as a broken session.
			pub, ok := s.publicKey.(*rsa.PublicKey)
			if !ok {
				return nil, nil, fmt.Errorf("pkcs11pool: PSS requested for a %T key", s.publicKey)
			}
			mech, err := pssMechanism(digest, pss, pub.N.BitLen())
			if err != nil {
				return nil, nil, err
			}
			return digest, mech, nil
		}
		// CKM_RSA_PKCS pads and nothing else, so the DigestInfo is built
		// here. Without it the token signs a bare digest and the result,
		// though well-formed, verifies nowhere.
		wrapped, err := pkcs1v15DigestInfo(digest, opts)
		if err != nil {
			return nil, nil, err
		}
		return wrapped, nil, nil

	default:
		return nil, nil, fmt.Errorf("pkcs11pool: unsupported key type for signing: %d", s.keyType)
	}
}

// signWith signs a block already prepared by prepare: the raw digest for EC
// and PSS, the message for EdDSA, the DigestInfo for RSA PKCS#1 v1.5. Every
// error it can return is a session fault, which is what makes Sign's
// recover-and-retry safe.
func (s *Signer) signWith(session pkcs11.SessionHandle, block []byte, mech []*pkcs11.Mechanism) ([]byte, error) {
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
	case ckkECEdwards:
		return s.pool.SignEdDSA(session, privHandle, block)
	case pkcs11.CKK_RSA:
		if mech != nil {
			return s.pool.SignWithMechanism(session, privHandle, block, mech)
		}
		return s.pool.SignRSAPKCS(session, privHandle, block)
	default:
		return nil, fmt.Errorf("pkcs11pool: unsupported key type for signing: %d", s.keyType)
	}
}

// Ensure Signer implements crypto.Signer at compile time.
var _ crypto.Signer = (*Signer)(nil)
