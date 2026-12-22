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
	// algorithm is the JWS name this key is configured to be named by,
	// empty unless WithAlgorithm was given. It overrides only the name
	// Algorithm reports; which signature a Sign produces is still decided
	// by the opts passed to Sign.
	algorithm string
	// eddsaParams decides which Edwards curves CKM_EDDSA carries a
	// CK_EDDSA_PARAMS for. The zero value is the specification's own
	// answer; see WithEdDSAParameters.
	eddsaParams EdDSAParameterMode
}

// SignerOption configures a Signer at construction.
type SignerOption func(*signerOptions)

type signerOptions struct {
	algorithm   string
	eddsaParams EdDSAParameterMode
}

// EdDSAParameterMode decides which Edwards curves CKM_EDDSA carries a
// CK_EDDSA_PARAMS for.
type EdDSAParameterMode int

const (
	// EdDSAParametersPerSpec is the default and what PKCS#11 v3.2 Table 73
	// asks for: a parameter for Ed448, where one is required, and none for
	// Ed25519, where it is optional and absence already means pure mode.
	EdDSAParametersPerSpec EdDSAParameterMode = iota
	// EdDSAParametersAlways sends the parameter for both curves, for a
	// token that wants one for Ed25519 as well.
	EdDSAParametersAlways
	// EdDSAParametersNever sends it for neither, for a token that refuses a
	// parameter it has no use for. A token that reads the parameter is then
	// left to infer pure mode from the key, which v3.2 Table 73 does not
	// promise it will do.
	EdDSAParametersNever
)

// WithEdDSAParameters overrides which curves CKM_EDDSA carries a
// CK_EDDSA_PARAMS for.
//
// The default follows the specification and needs no option. This exists
// for a token that disagrees with it - in either direction, because both
// disagreements are real: SoftHSM 2.6.1 accepts a parameter of any length
// for either curve without reading it, and tokens predating v3.0 reject a
// non-NULL pParameter outright.
func WithEdDSAParameters(mode EdDSAParameterMode) SignerOption {
	return func(o *signerOptions) { o.eddsaParams = mode }
}

// rsaMinKeyBits is the smallest RSA modulus RFC 7518 section 3.3 permits
// for the RS* and PS* algorithms.
const rsaMinKeyBits = 2048

// WithAlgorithm fixes the JWS algorithm name Algorithm reports for this key.
//
// This exists because an RSA key does not name its own hash. The key fixes
// the algorithm for EC and Edwards keys, so there the option can only
// confirm what the key already says and is refused when it contradicts it;
// for RSA it is the only way to ask for RS384, RS512 or a PSS name, since
// the default is RS256 and is no longer guessed from the modulus (#72).
//
// An algorithm the key cannot produce is refused by NewSigner rather than
// stored, so a misconfiguration stops the signer being built instead of
// surfacing as a rejected signature at a relying party. That includes an
// RSA key below the 2048-bit floor RFC 7518 section 3.3 sets for RS* and
// PS*; a key with no algorithm configured is left alone.
func WithAlgorithm(alg string) SignerOption {
	return func(o *signerOptions) { o.algorithm = alg }
}

// NewSigner creates a crypto.Signer for the key identified by sel.
// It resolves the public key once during construction.
func NewSigner(pool *Pool, sel KeySelector, opts ...SignerOption) (*Signer, error) {
	var o signerOptions
	for _, opt := range opts {
		opt(&o)
	}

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
		signer := &Signer{pool: pool, sel: sel, publicKey: pubKey, keyType: kt, edCurve: curve, eddsaParams: o.eddsaParams}
		if err := signer.setAlgorithm(o.algorithm); err != nil {
			return nil, err
		}
		return signer, nil
	}

	pubKey, err := pool.ExtractPublicKey(session, pubHandle)
	if err != nil {
		return nil, err
	}

	signer := &Signer{
		pool:        pool,
		sel:         sel,
		publicKey:   pubKey,
		keyType:     kt,
		eddsaParams: o.eddsaParams,
	}
	if err := signer.setAlgorithm(o.algorithm); err != nil {
		return nil, err
	}
	return signer, nil
}

// setAlgorithm records a configured algorithm name after checking the key
// can actually be named by it.
//
// Refused here, at construction, rather than honored and discovered later:
// a signer that reports an algorithm its key cannot produce makes a
// signature every verifier rejects, and the failure appears at the relying
// party rather than at the deployment that misconfigured it.
func (s *Signer) setAlgorithm(alg string) error {
	if alg == "" {
		return nil
	}

	// What the key itself says, which is the whole answer for everything
	// but RSA.
	natural := s.Algorithm()

	switch pub := s.publicKey.(type) {
	case *rsa.PublicKey:
		switch alg {
		case "RS256", "RS384", "RS512", "PS256", "PS384", "PS512":
		default:
			return fmt.Errorf("pkcs11pool: algorithm %q is not an RSA JWS algorithm", alg)
		}

		// RFC 7518 section 3.3 requires a key of at least 2048 bits for
		// every RS* and PS* algorithm. PSS makes the point concrete:
		// PS512 wants a 64-byte salt and a 1024-bit modulus has room for
		// 62, so pssMechanism refuses the signature this signer just
		// promised to make. Refuse the configuration instead, where the
		// deployment can read why.
		if bits := pub.N.BitLen(); bits < rsaMinKeyBits {
			return fmt.Errorf(
				"pkcs11pool: algorithm %q needs an RSA key of at least %d bits (RFC 7518 section 3.3); this key is %d",
				alg, rsaMinKeyBits, bits)
		}

		s.algorithm = alg
		return nil
	default:
		// EC and Edwards keys name themselves. An option that agrees is
		// accepted so a deployment may state it explicitly; one that
		// disagrees is a configuration error, not a preference.
		if natural == "" {
			return fmt.Errorf("pkcs11pool: this key has no JWS algorithm, so %q cannot be configured for it", alg)
		}
		if alg != natural {
			return fmt.Errorf("pkcs11pool: algorithm %q was configured, but this key can only be %q", alg, natural)
		}
		s.algorithm = alg
		return nil
	}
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
	// A configured name wins. NewSigner has already checked the key can be
	// named by it, so there is nothing to re-validate here.
	if s.algorithm != "" {
		return s.algorithm
	}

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
		// RS256, whatever the modulus, unless WithAlgorithm said
		// otherwise. No specification ties the hash to the key size: RFC
		// 7518 section 3.3 pairs RS256/384/512 with the hash alone. This
		// used to return RS512 at 4096 bits, so a deployment that grew its
		// HSM key silently renamed its algorithm and was refused by every
		// relying party configured for RS256. See issue #72.
		return "RS256"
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
		return s.prepareEdwards(digest, opts)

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

// prepareEdwards is prepare's CKM_EDDSA arm: what an Edwards key will sign,
// and under which mechanism, decided before any session is taken.
func (s *Signer) prepareEdwards(digest []byte, opts crypto.SignerOpts) ([]byte, []*pkcs11.Mechanism, error) {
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
	// context changes what gets signed (RFC 8032 section 5.1), and the
	// CK_EDDSA_PARAMS built here cannot carry one: pContextData has to
	// point at memory the token can read, and miekg/pkcs11 copies a
	// []byte parameter into an arena whose address it never hands back.
	// Honoring the request is therefore impossible, and ignoring it
	// would hand back a plain signature that fails to verify under the
	// options the caller asked for.
	if ed, ok := opts.(*ed25519.Options); ok && ed.Context != "" {
		return nil, nil, fmt.Errorf("pkcs11pool: Ed25519ctx is not supported: a context cannot be passed to CKM_EDDSA here")
	}
	// Built here, before a session is taken, because it can be refused:
	// a platform whose CK_EDDSA_PARAMS layout no token has confirmed
	// has nothing safe to send. A refusal at SignInit would reach
	// Sign's recovery path, which reads any failure as a broken session
	// - closing a healthy one, logging in again, and retrying something
	// that cannot succeed either time.
	mech, err := eddsaMechanism(s.edCurve, s.eddsaParams)
	if err != nil {
		return nil, nil, err
	}
	return digest, mech, nil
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
		return s.pool.signEdDSAWith(session, privHandle, block, mech)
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
