package cryptoutil

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"fmt"
)

// The RFC 9964 ML-DSA algorithm names, which are also the alg member of an
// AKP JWK and this package's canonical names for the three parameter sets.
const (
	MLDSA44Name = "ML-DSA-44"
	MLDSA65Name = "ML-DSA-65"
	MLDSA87Name = "ML-DSA-87"
)

// Algorithm describes a cryptographic algorithm across multiple protocol domains.
type Algorithm struct {
	Name    string      // Canonical name: "P-256", "RS256", etc.
	JWS     string      // JWS/JWA identifier (RFC 7518)
	XMLDSIG string      // XML-DSIG algorithm URI
	COSE    int         // COSE algorithm number (RFC 9053), 0 if not assigned
	Hash    crypto.Hash // Hash function for this algorithm
	KeyType string      // "EC", "RSA", "OKP", "AKP"

	// JWSFullySpecified and COSEFullySpecified are the RFC 9864
	// identifiers, which name the curve as well as the family.
	//
	// The two registries needed different amounts of fixing, so these
	// fields do not simply mirror each other:
	//
	// COSE had the problem in two places. RFC 9053's ES256 (-7), ES384
	// (-35) and ES512 (-36) name a hash without a curve, and its EdDSA
	// (-8) names a family without one. RFC 9864 Section 4.2.2 marks all
	// four Deprecated and registers fully-specified replacements:
	// ESP256 (-9), ESP384 (-51), ESP512 (-52), Ed25519 (-19) and Ed448
	// (-53).
	//
	// JOSE needed less. RFC 9864 Section 2.1 states that the ECDSA
	// registrations in RFC 7518 are ALREADY fully specified - ES256 is
	// P-256 with SHA-256 by definition - so no new JOSE names exist for
	// them and they are not deprecated. Only the JOSE "EdDSA" name was
	// polymorphic, and only it is deprecated, in favor of the Ed25519
	// and Ed448 names.
	//
	// So for ECDSA the JWS name is unchanged and only the COSE number
	// moves; for the Edwards curves both move; for RSA and ML-DSA
	// neither does, because neither was ever polymorphic. RFC 9864
	// registers no fully-specified RSA identifiers at all (Section 6.1).
	//
	// Why it matters: a polymorphic identifier cannot be acted on alone.
	// A deployment keyed on COSE -8 cannot tell an Ed448 signature from
	// an Ed25519 one, so it cannot deprecate one without refusing the
	// other, and code that picks a verifier from such a name has the
	// algorithm-confusion shape this package exists to avoid.
	//
	// JWS and COSE keep the older values, because that is what a peer
	// expects on the wire today and RFC 9864 sets no MUST for emitting
	// the new ones - its Section 4.4 says only that new deployments
	// SHOULD prefer them. Use these when both ends understand RFC 9864.
	JWSFullySpecified  string
	COSEFullySpecified int
}

// AlgorithmRegistry maps public keys to algorithms across protocol domains.
type AlgorithmRegistry struct {
	// CurveAlgorithms maps elliptic curve Params().Name to Algorithm.
	CurveAlgorithms map[string]*Algorithm
	// xmldsigIndex maps XML-DSIG algorithm URI to Algorithm.
	xmldsigIndex map[string]*Algorithm
	// All is the full list of registered algorithms.
	All []*Algorithm
}

// NewAlgorithmRegistry returns a registry pre-populated with standard NIST algorithms.
func NewAlgorithmRegistry() *AlgorithmRegistry {
	reg := &AlgorithmRegistry{
		CurveAlgorithms: make(map[string]*Algorithm),
		xmldsigIndex:    make(map[string]*Algorithm),
	}
	for _, a := range standardAlgorithms {
		reg.Register(a)
	}
	return reg
}

// Register adds an algorithm to the registry. If the algorithm has KeyType "EC",
// it is also indexed by its Name in CurveAlgorithms.
func (r *AlgorithmRegistry) Register(a *Algorithm) {
	// Fill in the fully-specified identifiers for a caller's own
	// algorithm that leaves them unset, so a custom entry cannot arrive
	// with a silent gap in these fields.
	//
	// EVERY BUILT-IN SETS BOTH EXPLICITLY, so nothing here writes to
	// them. That is deliberate: standardAlgorithms are package-level
	// pointers shared by every registry, and NewAlgorithmRegistry can
	// be called from any goroutine, so defaulting them here would be a
	// write to shared memory on each call - a data race, even though
	// each write stores the value already there.
	if a.JWSFullySpecified == "" {
		a.JWSFullySpecified = a.JWS
	}
	if a.COSEFullySpecified == 0 {
		a.COSEFullySpecified = a.COSE
	}

	r.All = append(r.All, a)
	if a.KeyType == "EC" {
		r.CurveAlgorithms[a.Name] = a
	}
	if a.XMLDSIG != "" {
		r.xmldsigIndex[a.XMLDSIG] = a
	}
}

// ByXMLDSIG returns the Algorithm registered for the given XML-DSIG URI,
// or nil if the URI is not recognized.
func (r *AlgorithmRegistry) ByXMLDSIG(uri string) *Algorithm {
	return r.xmldsigIndex[uri]
}

// ForKey returns the Algorithm for the given public key, or an error if the
// key type or curve is not recognized.
func (r *AlgorithmRegistry) ForKey(pub crypto.PublicKey) (*Algorithm, error) {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		name := k.Curve.Params().Name
		if a, ok := r.CurveAlgorithms[name]; ok {
			return a, nil
		}
		return nil, fmt.Errorf("cryptoutil: unsupported elliptic curve %q", name)
	case *rsa.PublicKey:
		// RS256, whatever the modulus. No specification ties the hash to
		// the key size: RFC 7518 section 3.3 pairs RS256/384/512 with the
		// hash alone and constrains the key only to a 2048-bit minimum, so
		// RS256 with a 4096-bit key is ordinary and widely deployed.
		//
		// This used to return RS384 at 3072 bits and RS512 at 4096, which
		// meant a deployment that grew its key silently renamed its
		// algorithm and was then refused by every relying party configured
		// for RS256. A caller that wants a wider hash says so; it is not
		// inferred from the key. See issue #72.
		//
		// The EC branch above is the model: it follows the curve's named
		// identity and refuses a curve it does not know, rather than
		// guessing from a bit length.
		return algRS256, nil
	case ed25519.PublicKey:
		return algEdDSA, nil
	}

	// ML-DSA, when crypto/mldsa is available. Set by algorithms_mldsa.go
	// under a go1.27 build tag so the rest keeps building on Go 1.26.
	if akpPublicKeyAlgorithm != nil {
		if alg, ok := akpPublicKeyAlgorithm(pub); ok {
			return alg, nil
		}
	}

	// A key type from outside this module, such as go-cryptoutil/ed448's
	// PublicKey. See algorithmFromJWKMethod.
	if alg, err, handled := algorithmFromJWKMethod(pub); handled {
		return alg, err
	}

	return nil, fmt.Errorf("cryptoutil: unsupported key type %T", pub)
}

// algorithmFromJWKMethod resolves a key type from outside this module, such
// as go-cryptoutil/ed448's PublicKey. The root module does not import it -
// that is what keeps circl out of every consumer's build - so such a key is
// recognized by the same JWK() method PublicKeyToJWK already uses rather
// than by its type.
//
// handled says whether pub offered that method at all, so that a key which
// did and still could not be identified reports why, instead of falling
// through to "unsupported key type" and losing the reason.
func algorithmFromJWKMethod(pub crypto.PublicKey) (alg *Algorithm, err error, handled bool) {
	jwker, ok := pub.(interface {
		JWK() (map[string]any, error)
	})
	if !ok {
		return nil, nil, false
	}

	jwk, err := jwker.JWK()
	if err != nil {
		return nil, fmt.Errorf("cryptoutil: %T could not describe itself as a JWK: %w", pub, err), true
	}

	// The crv member is what identifies an OKP key. Both Edwards curves
	// report the JWS name "EdDSA", so the name cannot do this job. An AKP
	// key carries its parameter set in alg (RFC 9964).
	switch kty, _ := jwk["kty"].(string); kty {
	case "OKP":
		crv, _ := jwk["crv"].(string)
		if a, ok := okpAlgorithms[crv]; ok {
			return a, nil, true
		}
		return nil, fmt.Errorf("cryptoutil: unsupported OKP curve %q", crv), true
	case "AKP":
		name, _ := jwk["alg"].(string)
		if a, ok := akpAlgorithms[name]; ok {
			return a, nil, true
		}
		return nil, fmt.Errorf("cryptoutil: unsupported AKP algorithm %q", name), true
	default:
		return nil, fmt.Errorf("cryptoutil: unsupported JWK key type %q", kty), true
	}
}

// akpPublicKeyAlgorithm resolves an ML-DSA key to its algorithm. It is set
// when crypto/mldsa is available (Go 1.27 and later), the same way
// akpPublicKeyToJWK is.
var akpPublicKeyAlgorithm func(pub crypto.PublicKey) (*Algorithm, bool)

// JWSAlgorithm returns the JWS/JWA algorithm name for the given public key.
func (r *AlgorithmRegistry) JWSAlgorithm(pub crypto.PublicKey) (string, error) {
	a, err := r.ForKey(pub)
	if err != nil {
		return "", err
	}
	return a.JWS, nil
}

// XMLDSIGAlgorithm returns the XML-DSIG algorithm URI for the given public key.
func (r *AlgorithmRegistry) XMLDSIGAlgorithm(pub crypto.PublicKey) (string, error) {
	a, err := r.ForKey(pub)
	if err != nil {
		return "", err
	}
	return a.XMLDSIG, nil
}

// COSEAlgorithm returns the COSE algorithm number for the given public key.
func (r *AlgorithmRegistry) COSEAlgorithm(pub crypto.PublicKey) (int, error) {
	a, err := r.ForKey(pub)
	if err != nil {
		return 0, err
	}
	if a.COSE == 0 {
		return 0, fmt.Errorf("cryptoutil: no COSE algorithm defined for %s", a.Name)
	}
	return a.COSE, nil
}

// CurveName returns the JWK curve name (e.g. "P-256") for an elliptic curve key.
func (r *AlgorithmRegistry) CurveName(pub *ecdsa.PublicKey) (string, error) {
	name := pub.Curve.Params().Name
	if _, ok := r.CurveAlgorithms[name]; ok {
		return name, nil
	}
	return "", fmt.Errorf("cryptoutil: unsupported curve %q", name)
}

// Standard algorithms.
var (
	algES256 = &Algorithm{Name: "P-256", JWS: "ES256", XMLDSIG: "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256", COSE: -7, Hash: crypto.SHA256, KeyType: "EC", JWSFullySpecified: "ES256", COSEFullySpecified: -9}
	algES384 = &Algorithm{Name: "P-384", JWS: "ES384", XMLDSIG: "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384", COSE: -35, Hash: crypto.SHA384, KeyType: "EC", JWSFullySpecified: "ES384", COSEFullySpecified: -51}
	algES512 = &Algorithm{Name: "P-521", JWS: "ES512", XMLDSIG: "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512", COSE: -36, Hash: crypto.SHA512, KeyType: "EC", JWSFullySpecified: "ES512", COSEFullySpecified: -52}
	algRS256 = &Algorithm{Name: "RS256", JWS: "RS256", XMLDSIG: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256", COSE: -257, Hash: crypto.SHA256, KeyType: "RSA", JWSFullySpecified: "RS256", COSEFullySpecified: -257}
	algRS384 = &Algorithm{Name: "RS384", JWS: "RS384", XMLDSIG: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384", COSE: -258, Hash: crypto.SHA384, KeyType: "RSA", JWSFullySpecified: "RS384", COSEFullySpecified: -258}
	algRS512 = &Algorithm{Name: "RS512", JWS: "RS512", XMLDSIG: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512", COSE: -259, Hash: crypto.SHA512, KeyType: "RSA", JWSFullySpecified: "RS512", COSEFullySpecified: -259}
	algEdDSA = &Algorithm{Name: "Ed25519", JWS: "EdDSA", XMLDSIG: "", COSE: -8, Hash: 0, KeyType: "OKP", JWSFullySpecified: "Ed25519", COSEFullySpecified: -19}
	algEd448 = &Algorithm{Name: "Ed448", JWS: "EdDSA", XMLDSIG: "", COSE: -8, Hash: 0, KeyType: "OKP", JWSFullySpecified: "Ed448", COSEFullySpecified: -53}

	// ML-DSA is fully specified by construction: each parameter set has
	// its own name and COSE number (RFC 9964), so there is nothing
	// polymorphic to resolve. PureML-DSA hashes the message internally,
	// so Hash stays 0 for the same reason it does for EdDSA.
	algMLDSA44 = &Algorithm{Name: MLDSA44Name, JWS: MLDSA44Name, COSE: -48, Hash: 0, KeyType: "AKP", JWSFullySpecified: MLDSA44Name, COSEFullySpecified: -48}
	algMLDSA65 = &Algorithm{Name: MLDSA65Name, JWS: MLDSA65Name, COSE: -49, Hash: 0, KeyType: "AKP", JWSFullySpecified: MLDSA65Name, COSEFullySpecified: -49}
	algMLDSA87 = &Algorithm{Name: MLDSA87Name, JWS: MLDSA87Name, COSE: -50, Hash: 0, KeyType: "AKP", JWSFullySpecified: MLDSA87Name, COSEFullySpecified: -50}
)

// okpAlgorithms maps a JWK crv member to its algorithm. The Edwards curves
// share one JWS name, so the curve is the only thing that tells them apart.
var okpAlgorithms = map[string]*Algorithm{
	"Ed25519": algEdDSA,
	"Ed448":   algEd448,
}

// akpAlgorithms maps an RFC 9964 AKP alg member to its algorithm.
var akpAlgorithms = map[string]*Algorithm{
	MLDSA44Name: algMLDSA44,
	MLDSA65Name: algMLDSA65,
	MLDSA87Name: algMLDSA87,
}

var standardAlgorithms = []*Algorithm{algES256, algES384, algES512, algRS256, algRS384, algRS512, algEdDSA, algEd448, algMLDSA44, algMLDSA65, algMLDSA87}

// ECDSAComponentSize returns the expected byte size of each r/s component
// for the given curve. This is useful when converting between ASN.1 DER and
// raw r||s ECDSA signatures.
func ECDSAComponentSize(curve elliptic.Curve) int {
	return (curve.Params().BitSize + 7) / 8
}
