package pkcs11pool

import (
	"crypto"
	"crypto/ed25519"
	"encoding/asn1"
	"fmt"

	"github.com/miekg/pkcs11"
)

// PKCS#11 v3.0 constants that miekg/pkcs11 v1.1.2 does not define.
//
//	CKK_EC_EDWARDS  PKCS#11 v3.0, table 32 (key types)
//	CKM_EDDSA       PKCS#11 v3.0, table 36 (mechanisms)
//
// Spelled out here rather than waiting for the library, because a token that
// holds an Ed25519 key is useless to a caller that cannot name its key type.
const (
	ckkECEdwards uint = 0x00000040
	ckmEDDSA     uint = 0x00001057
)

// Edwards curve identifiers. RFC 8410 section 3 assigns the OIDs; PKCS#11
// v3.0 section 2.3.5 allows CKA_EC_PARAMS to carry either the OID or a
// PrintableString naming the curve, and tokens differ, so both are read.
var (
	oidEd25519 = asn1.ObjectIdentifier{1, 3, 101, 112}
	oidEd448   = asn1.ObjectIdentifier{1, 3, 101, 113}
)

// ed448PublicKeySize is RFC 8032's: 57 bytes, not 56.
const ed448PublicKeySize = 57

// edwardsCurve names the curve an Edwards key sits on.
type edwardsCurve string

const (
	edwardsEd25519 edwardsCurve = "Ed25519"
	edwardsEd448   edwardsCurve = "Ed448"
)

// edwardsCurveFromParams reads CKA_EC_PARAMS for a CKK_EC_EDWARDS key.
//
// It refuses anything it does not recognize instead of guessing from the
// length of the point that follows: a key on an unknown Edwards curve has no
// algorithm this package can name, and signing with it would produce a
// signature whose meaning the caller cannot state.
func edwardsCurveFromParams(params []byte) (edwardsCurve, error) {
	if len(params) == 0 {
		return "", fmt.Errorf("pkcs11pool: Edwards key has empty CKA_EC_PARAMS")
	}

	var oid asn1.ObjectIdentifier
	if rest, err := asn1.Unmarshal(params, &oid); err == nil && len(rest) == 0 {
		switch {
		case oid.Equal(oidEd25519):
			return edwardsEd25519, nil
		case oid.Equal(oidEd448):
			return edwardsEd448, nil
		default:
			return "", fmt.Errorf("pkcs11pool: unsupported Edwards curve OID %v", oid)
		}
	}

	// The PrintableString form, as RFC 8032 names the curves.
	var name string
	if rest, err := asn1.Unmarshal(params, &name); err == nil && len(rest) == 0 {
		switch name {
		case "edwards25519", "Ed25519":
			return edwardsEd25519, nil
		case "edwards448", "Ed448":
			return edwardsEd448, nil
		default:
			return "", fmt.Errorf("pkcs11pool: unsupported Edwards curve %q", name)
		}
	}

	return "", fmt.Errorf("pkcs11pool: CKA_EC_PARAMS is neither an OID nor a curve name (% x)", params)
}

// ExtractEdwardsPublicKey reads an Ed25519 or Ed448 public key from the token.
//
// Ed25519 comes back as [ed25519.PublicKey]. Ed448 comes back as raw bytes:
// the standard library has no Ed448 type, and this module does not import
// go-cryptoutil/ed448 for one, so the caller converts. The curve is reported
// alongside so a caller never has to infer it from the length.
func (p *Pool) ExtractEdwardsPublicKey(session pkcs11.SessionHandle, handle pkcs11.ObjectHandle) (crypto.PublicKey, edwardsCurve, error) {
	attrs, err := p.ctx.GetAttributeValue(session, handle, []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_EC_POINT, nil),
		pkcs11.NewAttribute(pkcs11.CKA_EC_PARAMS, nil),
	})
	if err != nil {
		return nil, "", fmt.Errorf("pkcs11pool: get Edwards attrs: %w", err)
	}

	curve, err := edwardsCurveFromParams(attrs[1].Value)
	if err != nil {
		return nil, "", err
	}

	raw := attrs[0].Value
	if len(raw) == 0 {
		return nil, "", fmt.Errorf("pkcs11pool: Edwards key has empty CKA_EC_POINT")
	}

	// PKCS#11 v3.0 says CKA_EC_POINT for an Edwards key is the public key
	// bytes wrapped in an OCTET STRING, but tokens are not consistent about
	// the wrapper, so unwrap it only when it is really there.
	//
	pub, err := edwardsPublicKeyFromPoint(curve, raw)
	if err != nil {
		return nil, "", err
	}
	return pub, curve, nil
}

// edwardsPublicKeyFromPoint turns a CKA_EC_POINT into a public key.
//
// The length decides whether the point is wrapped, and it has to be checked
// FIRST: a raw key is just 32 or 57 bytes with no structure, so one can
// legitimately begin 0x04 followed by its own length and parse as a perfectly
// good OCTET STRING. 041ece2a6b731ce1d24927fa80de1224f26cf76b3bf35581045ab-
// 5027d0dffcf is a valid Ed25519 key that "unwraps" to 30 bytes. Unwrapping
// whatever parses would corrupt about one key in 8000 - rare enough to pass
// every test and fail in production.
func edwardsPublicKeyFromPoint(curve edwardsCurve, raw []byte) (crypto.PublicKey, error) {
	want, err := edwardsKeySize(curve)
	if err != nil {
		return nil, err
	}

	if len(raw) != want {
		var unwrapped []byte
		if rest, err := asn1.Unmarshal(raw, &unwrapped); err == nil && len(rest) == 0 {
			raw = unwrapped
		}
	}
	if len(raw) != want {
		return nil, fmt.Errorf("pkcs11pool: %s public key is %d bytes, want %d", curve, len(raw), want)
	}

	if curve == edwardsEd25519 {
		return ed25519.PublicKey(append([]byte(nil), raw...)), nil
	}
	return append([]byte(nil), raw...), nil
}

// edwardsKeySize gives the public key length for a curve, per RFC 8032
// (Ed448 is 57 bytes, not 56).
func edwardsKeySize(curve edwardsCurve) (int, error) {
	switch curve {
	case edwardsEd25519:
		return ed25519.PublicKeySize, nil
	case edwardsEd448:
		return ed448PublicKeySize, nil
	default:
		return 0, fmt.Errorf("pkcs11pool: unsupported Edwards curve %q", curve)
	}
}

// SignEdDSA signs a message with CKM_EDDSA and no mechanism parameter,
// which selects PureEdDSA on every token that takes one.
//
// This is the Ed25519 shape: v3.2 Table 73 marks the parameter optional for
// Ed25519 and absence means pure mode, so a token that is happy with no
// parameter today is not asked to change. Ed448 is marked required there,
// and goes through a [Signer], which knows the key's curve and sends the
// parameter.
//
// The argument is the MESSAGE, not a digest: PureEdDSA hashes internally
// (RFC 8032 section 4), which is also why crypto.Signer implementations for
// Ed25519 take crypto.Hash(0). Handing this a digest produces a signature
// over the wrong thing, and it will verify nowhere.
func (p *Pool) SignEdDSA(session pkcs11.SessionHandle, privKey pkcs11.ObjectHandle, message []byte) ([]byte, error) {
	return p.signEdDSAWith(session, privKey, message,
		[]*pkcs11.Mechanism{pkcs11.NewMechanism(ckmEDDSA, nil)})
}

// eddsaMechanism builds the CKM_EDDSA mechanism for a curve in pure mode.
//
// By default Ed448 carries a CK_EDDSA_PARAMS, because v3.2 Table 73 marks
// one required there, and Ed25519 carries none, because there it is optional
// and its absence already means pure mode - so a token that is happy today
// is not asked to change. [WithEdDSAParameters] overrides that either way
// for a token that disagrees.
//
// It can fail, and the failure has to reach the caller before a session is
// taken: on a platform whose CK_EDDSA_PARAMS layout no token has confirmed
// there is nothing safe to send, and discovering that at SignInit would look
// like a broken session rather than a request that cannot be served.
func eddsaMechanism(curve edwardsCurve, mode EdDSAParameterMode) ([]*pkcs11.Mechanism, error) {
	send := curve == edwardsEd448
	switch mode {
	case EdDSAParametersAlways:
		send = true
	case EdDSAParametersNever:
		send = false
	case EdDSAParametersPerSpec:
	}
	if !send {
		return []*pkcs11.Mechanism{pkcs11.NewMechanism(ckmEDDSA, nil)}, nil
	}
	params, err := pureEdDSAParams()
	if err != nil {
		return nil, err
	}
	return []*pkcs11.Mechanism{pkcs11.NewMechanism(ckmEDDSA, params)}, nil
}

// signEdDSAWith runs one CKM_EDDSA signature under a mechanism already
// built. Every error it returns is the session's, which is what lets Sign
// recover and retry.
func (p *Pool) signEdDSAWith(session pkcs11.SessionHandle, privKey pkcs11.ObjectHandle, message []byte, mech []*pkcs11.Mechanism) ([]byte, error) {
	// miekg/pkcs11 panics on anything but exactly one mechanism, and a
	// panic in a signing path takes the caller's process with it.
	if len(mech) != 1 {
		return nil, fmt.Errorf("pkcs11pool: EdDSA needs exactly one mechanism, got %d", len(mech))
	}
	if err := p.ctx.SignInit(session, mech, privKey); err != nil {
		return nil, fmt.Errorf("pkcs11pool: EdDSA SignInit: %w", err)
	}
	sig, err := p.ctx.Sign(session, message)
	if err != nil {
		return nil, fmt.Errorf("pkcs11pool: EdDSA Sign: %w", err)
	}
	return sig, nil
}
