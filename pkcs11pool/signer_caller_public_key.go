package pkcs11pool

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"fmt"

	"github.com/miekg/pkcs11"
)

// NewSignerForPublicKey builds a Signer for a key whose token holds no
// CKO_PUBLIC_KEY object, taking the public key from the caller instead.
//
// NewSigner reads the public key off the token, which is the right thing to
// do when the token has one. Some tokens hold only the private key and the
// certificate that goes with it; there the public key the caller already has
// - from that certificate, say - is the only copy there is. See issue #75.
//
// Nothing about a public key handed in says it belongs to the private key on
// the token, and the token will not say so either: a mismatched pair produces
// signatures that verify nowhere, discovered at whatever relying party is
// unlucky enough to be first. So the pair is PROVED here, by signing a random
// probe with the private key and verifying it under the public key supplied.
// A signer is returned only when that verification succeeds; a probe that
// cannot be made or cannot be checked is a refusal, never a pass.
//
// Ed448 is refused: CKM_EDDSA needs a CK_EDDSA_PARAMS that miekg/pkcs11
// cannot build (issue #73), so no probe can be signed, so no proof can be
// had. Returning an unproved signer instead would hand back the exact thing
// this constructor exists to prevent.
func NewSignerForPublicKey(pool *Pool, sel KeySelector, pub crypto.PublicKey, opts ...SignerOption) (*Signer, error) {
	var o signerOptions
	for _, opt := range opts {
		opt(&o)
	}

	if nilPublicKey(pub) {
		return nil, fmt.Errorf("pkcs11pool: no public key supplied, so the key pair cannot be proved")
	}

	wantType, curve, err := keyTypeForPublicKey(pub)
	if err != nil {
		return nil, err
	}

	session, err := pool.Acquire(context.Background())
	if err != nil {
		return nil, fmt.Errorf("pkcs11pool: signer acquire: %w", err)
	}
	defer pool.Release(session)

	privHandle, err := pool.findTheOnlyPrivateKey(session, sel)
	if err != nil {
		return nil, err
	}

	// What the token says this key is, checked against what the caller
	// handed in. A disagreement here means the selector and the public key
	// name different keys, and the probe below would fail anyway - but with
	// a mechanism error from the token rather than a sentence saying which
	// two things did not match.
	gotType, err := pool.KeyType(session, privHandle)
	if err != nil {
		return nil, fmt.Errorf("pkcs11pool: cannot read the key type of the private key, so it cannot be checked against the public key supplied: %w", err)
	}
	if gotType != wantType {
		return nil, fmt.Errorf("pkcs11pool: the public key supplied is a %s key, but the private key on the token is key type %d", keyTypeName(wantType), gotType)
	}

	signer := &Signer{
		pool:      pool,
		sel:       sel,
		publicKey: pub,
		keyType:   wantType,
		edCurve:   curve,
	}
	if err := signer.setAlgorithm(o.algorithm); err != nil {
		return nil, err
	}

	if err := signer.proveKeyPair(session, privHandle); err != nil {
		return nil, err
	}
	return signer, nil
}

// NewSignerFromCertificate builds a Signer for a key whose token holds no
// CKO_PUBLIC_KEY object, taking the public key from the certificate stored
// alongside the key.
//
// This is the layout crypto11 accepted and the one issue #75 is about: the
// token holds a private key and its certificate, and nothing else. The
// certificate is found by the same selector as the key, and the pair is
// proved exactly as in NewSignerForPublicKey - a certificate sitting next to
// a key is not evidence that it describes it.
func NewSignerFromCertificate(pool *Pool, sel KeySelector, opts ...SignerOption) (*Signer, error) {
	session, err := pool.Acquire(context.Background())
	if err != nil {
		return nil, fmt.Errorf("pkcs11pool: signer acquire: %w", err)
	}
	certHandle, err := pool.FindCertificate(session, sel)
	if err != nil {
		pool.Release(session)
		return nil, err
	}
	cert, err := pool.ExtractCertificate(session, certHandle)
	if err != nil {
		pool.Release(session)
		return nil, err
	}
	// Released before the constructor below takes one of its own: a pool of
	// a single session would otherwise deadlock against itself.
	pool.Release(session)

	return NewSignerForPublicKey(pool, sel, cert.PublicKey, opts...)
}

// findTheOnlyPrivateKey locates the private key for sel and refuses a
// selector that matches more than one.
//
// FindPrivateKey takes the first match, and Sign repeats that lookup on every
// checkout. Two private keys under one selector would let the probe prove one
// of them while a later lookup takes the other, so the signer would hand back
// signatures that do not verify under Public() - the exact failure these
// constructors exist to prevent. FindCertificate already refuses an ambiguous
// selector, for the same reason.
//
// An empty selector is not refused here, unlike in FindCertificate: a token
// holding exactly one private key is answered unambiguously by it, and that
// is a layout NewSigner has always served. Only ambiguity is refused.
func (p *Pool) findTheOnlyPrivateKey(session pkcs11.SessionHandle, sel KeySelector) (pkcs11.ObjectHandle, error) {
	template := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PRIVATE_KEY),
	}
	if sel.Label != "" {
		template = append(template, pkcs11.NewAttribute(pkcs11.CKA_LABEL, sel.Label))
	}
	if sel.ID != nil {
		template = append(template, pkcs11.NewAttribute(pkcs11.CKA_ID, sel.ID))
	}

	if err := p.ctx.FindObjectsInit(session, template); err != nil {
		return 0, fmt.Errorf("pkcs11pool: find init (private): %w", err)
	}
	defer p.ctx.FindObjectsFinal(session) //nolint:errcheck

	// Up to two, so a second match is seen rather than inferred. collectUpTo
	// keeps asking rather than trusting one call: a module that hands matches
	// over one at a time would otherwise make an ambiguous selector look
	// unique, and this function exists precisely to refuse that.
	handles, err := collectUpTo(2, p.finder(session))
	if err != nil {
		return 0, fmt.Errorf("pkcs11pool: find objects (private): %w", err)
	}
	switch len(handles) {
	case 0:
		return 0, fmt.Errorf("pkcs11pool: private key not found (label=%q, id=%x)", sel.Label, sel.ID)
	case 1:
		return handles[0], nil
	default:
		return 0, fmt.Errorf(
			"pkcs11pool: the selector (label=%q, id=%x) matches more than one private key, so the key proved here might not be the key signed with later",
			sel.Label, sel.ID)
	}
}

// keyTypeForPublicKey names the CKA_KEY_TYPE a public key of this Go type
// must sit under, and the Edwards curve where there is one.
//
// It refuses a key it cannot name rather than letting the probe decide: an
// unusable public key should stop the construction with a sentence about the
// key, not with a mechanism error from the token.
func keyTypeForPublicKey(pub crypto.PublicKey) (uint, edwardsCurve, error) {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if k.Curve == nil || k.X == nil || k.Y == nil {
			return 0, "", fmt.Errorf("pkcs11pool: the ECDSA public key supplied is incomplete")
		}
		return pkcs11.CKK_EC, "", nil

	case *rsa.PublicKey:
		if k.N == nil || k.E == 0 {
			return 0, "", fmt.Errorf("pkcs11pool: the RSA public key supplied is incomplete")
		}
		return pkcs11.CKK_RSA, "", nil

	case ed25519.PublicKey:
		if len(k) != ed25519.PublicKeySize {
			return 0, "", fmt.Errorf("pkcs11pool: the Ed25519 public key supplied is %d bytes, want %d", len(k), ed25519.PublicKeySize)
		}
		return ckkECEdwards, edwardsEd25519, nil

	default:
		return 0, "", fmt.Errorf("pkcs11pool: %T is not a public key this package can sign under", pub)
	}
}

// keyTypeName names a CKA_KEY_TYPE for an error message.
func keyTypeName(kt uint) string {
	switch kt {
	case pkcs11.CKK_EC:
		return "ECDSA"
	case pkcs11.CKK_RSA:
		return "RSA"
	case ckkECEdwards:
		return "Edwards"
	default:
		return fmt.Sprintf("key type %d", kt)
	}
}

// probeSize is the length of the random value signed to prove a key pair.
// It is a nonce, not a secret: 32 bytes is far past any birthday concern and
// the same size for every key type.
const probeSize = 32

// proveKeyPair signs a fresh random probe with the token's private key and
// verifies the signature under the public key the signer was given.
//
// This is the whole reason a caller-supplied public key is accepted at all.
// The check is a real one: the probe is random per call, so a token replaying
// a stored signature does not pass, and every outcome other than "the
// signature verified" is an error. A hash that cannot be chosen, a mechanism
// that cannot be run, a verification that returns false - all refusals.
func (s *Signer) proveKeyPair(session pkcs11.SessionHandle, priv pkcs11.ObjectHandle) error {
	probe := make([]byte, probeSize)
	if _, err := rand.Read(probe); err != nil {
		return fmt.Errorf("pkcs11pool: cannot draw a probe to prove the key pair: %w", err)
	}

	switch s.keyType {
	case pkcs11.CKK_EC:
		return s.proveECDSAKeyPair(session, priv, probe)
	case pkcs11.CKK_RSA:
		return s.proveRSAKeyPair(session, priv, probe)
	case ckkECEdwards:
		return s.proveEdwardsKeyPair(session, priv, probe)
	default:
		return fmt.Errorf("pkcs11pool: unsupported key type for signing: %d", s.keyType)
	}
}

// proveECDSAKeyPair signs the probe's digest with CKM_ECDSA and checks it
// under the public key supplied.
func (s *Signer) proveECDSAKeyPair(session pkcs11.SessionHandle, priv pkcs11.ObjectHandle, probe []byte) error {
	pub, ok := s.publicKey.(*ecdsa.PublicKey)
	if !ok {
		return fmt.Errorf("pkcs11pool: expected an ECDSA public key, got %T", s.publicKey)
	}
	hash, err := ecdsaProbeHash(pub.Curve)
	if err != nil {
		return err
	}
	h := hash.New()
	h.Write(probe)
	digest := h.Sum(nil)

	sig, err := s.pool.SignECDSAForCurve(session, priv, digest, pub.Curve)
	if err != nil {
		return fmt.Errorf("pkcs11pool: the key pair could not be proved: %w", err)
	}
	if !ecdsa.VerifyASN1(pub, digest, sig) {
		return errKeyPairMismatch
	}
	return nil
}

// proveRSAKeyPair signs the probe and checks it under the public key
// supplied, using the mechanism this signer will actually sign with.
//
// Which mechanism that is comes from the configured algorithm, because an
// RSA key does not name its own. A key the token restricts to
// CKM_RSA_PKCS_PSS would refuse a PKCS#1 v1.5 probe and so refuse a signer
// it can perfectly well back; a key restricted the other way would refuse a
// PSS one. Probing under what Sign will use avoids both, and proves the
// configuration at the same time as the pair.
func (s *Signer) proveRSAKeyPair(session pkcs11.SessionHandle, priv pkcs11.ObjectHandle, probe []byte) error {
	pub, ok := s.publicKey.(*rsa.PublicKey)
	if !ok {
		return fmt.Errorf("pkcs11pool: expected an RSA public key, got %T", s.publicKey)
	}

	hash, pss := rsaProbeOptions(s.algorithm)
	h := hash.New()
	h.Write(probe)
	digest := h.Sum(nil)

	if pss != nil {
		mech, err := pssMechanism(digest, pss, pub.N.BitLen())
		if err != nil {
			return err
		}
		sig, err := s.pool.SignWithMechanism(session, priv, digest, mech)
		if err != nil {
			return fmt.Errorf("pkcs11pool: the key pair could not be proved: %w", err)
		}
		if err := rsa.VerifyPSS(pub, hash, digest, sig, pss); err != nil {
			return errKeyPairMismatch
		}
		return nil
	}

	block, err := pkcs1v15DigestInfo(digest, hash)
	if err != nil {
		return err
	}
	sig, err := s.pool.SignRSAPKCS(session, priv, block)
	if err != nil {
		return fmt.Errorf("pkcs11pool: the key pair could not be proved: %w", err)
	}
	if err := rsa.VerifyPKCS1v15(pub, hash, digest, sig); err != nil { // NOSONAR: the padding is the token's own, chosen by the configured algorithm; the probe only identifies the key
		return errKeyPairMismatch
	}
	return nil
}

// rsaProbeOptions picks the hash and, for a PSS algorithm, the PSS options
// the probe should be signed under.
//
// An unconfigured key is RS256, which is what Algorithm() reports for an RSA
// key with no algorithm set. Every name here has already been accepted by
// setAlgorithm, so an unrecognized one can only be a key that names itself,
// and RS256 is the right answer for it too.
func rsaProbeOptions(algorithm string) (crypto.Hash, *rsa.PSSOptions) {
	switch algorithm {
	case "RS384":
		return crypto.SHA384, nil
	case "RS512":
		return crypto.SHA512, nil
	case "PS256":
		return crypto.SHA256, &rsa.PSSOptions{Hash: crypto.SHA256, SaltLength: rsa.PSSSaltLengthEqualsHash}
	case "PS384":
		return crypto.SHA384, &rsa.PSSOptions{Hash: crypto.SHA384, SaltLength: rsa.PSSSaltLengthEqualsHash}
	case "PS512":
		return crypto.SHA512, &rsa.PSSOptions{Hash: crypto.SHA512, SaltLength: rsa.PSSSaltLengthEqualsHash}
	default:
		return crypto.SHA256, nil
	}
}

// proveEdwardsKeyPair signs the probe with CKM_EDDSA and checks it under the
// public key supplied.
func (s *Signer) proveEdwardsKeyPair(session pkcs11.SessionHandle, priv pkcs11.ObjectHandle, probe []byte) error {
	if s.edCurve != edwardsEd25519 {
		return fmt.Errorf("pkcs11pool: a %s key pair cannot be proved: CKM_EDDSA needs CK_EDDSA_PARAMS, which miekg/pkcs11 cannot build", s.edCurve)
	}
	pub, ok := s.publicKey.(ed25519.PublicKey)
	if !ok {
		return fmt.Errorf("pkcs11pool: expected an Ed25519 public key, got %T", s.publicKey)
	}
	// PureEdDSA signs the message, so the probe goes in whole.
	sig, err := s.pool.SignEdDSA(session, priv, probe)
	if err != nil {
		return fmt.Errorf("pkcs11pool: the key pair could not be proved: %w", err)
	}
	if !ed25519.Verify(pub, probe, sig) {
		return errKeyPairMismatch
	}
	return nil
}

// errKeyPairMismatch is the refusal when the probe signature does not verify.
var errKeyPairMismatch = fmt.Errorf(
	"pkcs11pool: the public key supplied does not belong to the private key on the token: a probe signed by the token did not verify under it")

// ecdsaProbeHash picks a hash whose output the curve can actually sign.
//
// CKM_ECDSA signs the digest as a number modulo the group order, so a digest
// wider than the curve is truncated. For a probe that would still verify -
// Go truncates the same way - but it would be proving the pair over a
// shortened value, and a curve narrower than every hash offered here would
// leave the choice silent. Pairing each curve with its own hash keeps the
// proof over the whole digest, and an unknown curve is refused rather than
// given SHA-256 by default.
func ecdsaProbeHash(curve elliptic.Curve) (crypto.Hash, error) {
	if curve == nil {
		return 0, fmt.Errorf("pkcs11pool: the ECDSA public key supplied names no curve")
	}
	switch curve.Params().Name {
	case "P-256":
		return crypto.SHA256, nil
	case "P-384":
		return crypto.SHA384, nil
	case "P-521":
		return crypto.SHA512, nil
	default:
		return 0, fmt.Errorf("pkcs11pool: curve %q has no probe hash, so the key pair cannot be proved", curve.Params().Name)
	}
}
