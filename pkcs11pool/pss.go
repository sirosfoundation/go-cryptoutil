package pkcs11pool

import (
	"crypto"
	"crypto/rsa"
	"fmt"

	"github.com/miekg/pkcs11"
)

// pssMechanism builds CKM_RSA_PKCS_PSS parameters for the given options.
//
// CKM_RSA_PKCS_PSS takes the bare digest, not a DigestInfo: the hash and the
// mask-generation function travel in the mechanism parameters instead, so
// they have to agree with the digest actually handed over. A mismatch there
// is not caught by the token - it signs whatever it is given under whatever
// it was told - so the digest length is checked against the named hash here.
func pssMechanism(digest []byte, opts *rsa.PSSOptions, modBits int) ([]*pkcs11.Mechanism, error) {
	h := opts.Hash
	if h == 0 {
		return nil, fmt.Errorf("pkcs11pool: PSS options name no hash")
	}

	// The supported-hash switch comes FIRST. crypto.Hash.Size panics for a
	// hash that was never registered, so checking the digest length against
	// an arbitrary crypto.Hash value would crash the caller instead of
	// returning the error two lines below.
	var hashAlg, mgf uint
	switch h {
	case crypto.SHA256:
		hashAlg, mgf = pkcs11.CKM_SHA256, pkcs11.CKG_MGF1_SHA256
	case crypto.SHA384:
		hashAlg, mgf = pkcs11.CKM_SHA384, pkcs11.CKG_MGF1_SHA384
	case crypto.SHA512:
		hashAlg, mgf = pkcs11.CKM_SHA512, pkcs11.CKG_MGF1_SHA512
	default:
		return nil, fmt.Errorf("pkcs11pool: unsupported PSS hash %v", h)
	}

	if len(digest) != h.Size() {
		return nil, fmt.Errorf("pkcs11pool: digest is %d bytes, but %v produces %d", len(digest), h, h.Size())
	}

	salt, err := pssSaltLength(opts, h)
	if err != nil {
		return nil, err
	}

	// RFC 8017 section 9.1.1 step 3: emLen must be at least hLen + sLen + 2,
	// where emLen counts the bits of the modulus less one. A salt past that
	// is a request the key cannot satisfy, and the token is where it would
	// otherwise be caught - too late, because Sign reads a refusal from the
	// token as a broken session and churns it.
	if maxSalt := (modBits-1+7)/8 - h.Size() - 2; maxSalt < 0 || salt > uint(maxSalt) {
		return nil, fmt.Errorf("pkcs11pool: a %d-byte salt does not fit a %d-bit key with %v (at most %d)", salt, modBits, h, maxSalt)
	}

	return []*pkcs11.Mechanism{
		pkcs11.NewMechanism(pkcs11.CKM_RSA_PKCS_PSS, pkcs11.NewPSSParams(hashAlg, mgf, salt)),
	}, nil
}

// pssSaltLength turns crypto/rsa's salt-length convention into the explicit
// byte count PKCS#11 requires.
//
// rsa.PSSSaltLengthAuto means "as large as the key allows" when crypto/rsa
// signs, which a token cannot be asked for: the mechanism takes a number.
// Both Auto and EqualsHash therefore become the hash length, which is what
// the JWS PS256/PS384/PS512 algorithms require (RFC 7518 section 3.5) and
// what a verifier expecting those will check. A caller that needs a
// different salt gives a positive length explicitly.
func pssSaltLength(opts *rsa.PSSOptions, h crypto.Hash) (uint, error) {
	switch n := opts.SaltLength; {
	case n == rsa.PSSSaltLengthAuto, n == rsa.PSSSaltLengthEqualsHash:
		return uint(h.Size()), nil
	case n > 0:
		return uint(n), nil
	default:
		return 0, fmt.Errorf("pkcs11pool: invalid PSS salt length %d", n)
	}
}

// SignWithMechanism signs a block under a mechanism the caller has already
// built.
//
// By the time this runs, everything that could be wrong about the request -
// the hash, the salt length, the digest's length - has been decided, so every
// error it returns is a session fault. That is what lets Signer.Sign treat a
// failure here as grounds for recover-and-retry.
func (p *Pool) SignWithMechanism(session pkcs11.SessionHandle, privKey pkcs11.ObjectHandle, block []byte, mech []*pkcs11.Mechanism) ([]byte, error) {
	if err := p.ctx.SignInit(session, mech, privKey); err != nil {
		return nil, fmt.Errorf("pkcs11pool: SignInit: %w", err)
	}
	sig, err := p.ctx.Sign(session, block)
	if err != nil {
		return nil, fmt.Errorf("pkcs11pool: Sign: %w", err)
	}
	return sig, nil
}
