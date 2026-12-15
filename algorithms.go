package cryptoutil

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"fmt"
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
	// They differ from JWS and COSE only for the Edwards curves, where
	// RFC 8037 and RFC 9053 give both Ed25519 and Ed448 the single name
	// "EdDSA" (COSE -8) and leave the curve to travel separately in the
	// key's crv member. An identifier that does not say which curve was
	// used cannot be acted on alone: a deployment keyed on "EdDSA"
	// cannot tell the two apart, so it cannot deprecate one without
	// refusing the other, and code that picks a verifier from the name
	// has the algorithm-confusion shape this package exists to avoid.
	//
	// JWS and COSE stay the interoperable defaults, because RFC 8037 is
	// what a JOSE peer expects on the wire today. Prefer these when
	// both ends understand RFC 9864.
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
	// For every algorithm but the Edwards curves the ordinary identifier
	// already names exactly one curve, so it IS the fully-specified one.
	// Defaulting here rather than repeating it on each entry means a new
	// algorithm cannot arrive with a silent gap in these fields - which
	// is a mistake this very package made while they were being added.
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
		bits := k.N.BitLen()
		switch {
		case bits >= 4096:
			return algRS512, nil
		case bits >= 3072:
			return algRS384, nil
		default:
			return algRS256, nil
		}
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
	// PublicKey. The root module does not import it - that is what keeps
	// circl out of every consumer's build - so it is recognized by the
	// same JWK() method PublicKeyToJWK already uses rather than by type.
	//
	// The crv member is what identifies it. Both Edwards curves report
	// the JWS name "EdDSA", so the name cannot do this job.
	if jwker, ok := pub.(interface {
		JWK() (map[string]any, error)
	}); ok {
		jwk, err := jwker.JWK()
		if err != nil {
			return nil, fmt.Errorf("cryptoutil: %T could not describe itself as a JWK: %w", pub, err)
		}
		switch kty, _ := jwk["kty"].(string); kty {
		case "OKP":
			crv, _ := jwk["crv"].(string)
			if alg, ok := okpAlgorithms[crv]; ok {
				return alg, nil
			}
			return nil, fmt.Errorf("cryptoutil: unsupported OKP curve %q", crv)
		case "AKP":
			name, _ := jwk["alg"].(string)
			if alg, ok := akpAlgorithms[name]; ok {
				return alg, nil
			}
			return nil, fmt.Errorf("cryptoutil: unsupported AKP algorithm %q", name)
		}
	}

	return nil, fmt.Errorf("cryptoutil: unsupported key type %T", pub)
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
	algES256 = &Algorithm{Name: "P-256", JWS: "ES256", XMLDSIG: "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256", COSE: -7, Hash: crypto.SHA256, KeyType: "EC"}
	algES384 = &Algorithm{Name: "P-384", JWS: "ES384", XMLDSIG: "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384", COSE: -35, Hash: crypto.SHA384, KeyType: "EC"}
	algES512 = &Algorithm{Name: "P-521", JWS: "ES512", XMLDSIG: "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512", COSE: -36, Hash: crypto.SHA512, KeyType: "EC"}
	algRS256 = &Algorithm{Name: "RS256", JWS: "RS256", XMLDSIG: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256", COSE: -257, Hash: crypto.SHA256, KeyType: "RSA"}
	algRS384 = &Algorithm{Name: "RS384", JWS: "RS384", XMLDSIG: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384", COSE: -258, Hash: crypto.SHA384, KeyType: "RSA"}
	algRS512 = &Algorithm{Name: "RS512", JWS: "RS512", XMLDSIG: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512", COSE: -259, Hash: crypto.SHA512, KeyType: "RSA"}
	algEdDSA = &Algorithm{Name: "Ed25519", JWS: "EdDSA", XMLDSIG: "", COSE: -8, Hash: 0, KeyType: "OKP", JWSFullySpecified: "Ed25519", COSEFullySpecified: -19}
	algEd448 = &Algorithm{Name: "Ed448", JWS: "EdDSA", XMLDSIG: "", COSE: -8, Hash: 0, KeyType: "OKP", JWSFullySpecified: "Ed448", COSEFullySpecified: -53}

	// ML-DSA is fully specified by construction: each parameter set has
	// its own name and COSE number (RFC 9964), so there is nothing
	// polymorphic to resolve. PureML-DSA hashes the message internally,
	// so Hash stays 0 for the same reason it does for EdDSA.
	algMLDSA44 = &Algorithm{Name: "ML-DSA-44", JWS: "ML-DSA-44", COSE: -48, Hash: 0, KeyType: "AKP", JWSFullySpecified: "ML-DSA-44", COSEFullySpecified: -48}
	algMLDSA65 = &Algorithm{Name: "ML-DSA-65", JWS: "ML-DSA-65", COSE: -49, Hash: 0, KeyType: "AKP", JWSFullySpecified: "ML-DSA-65", COSEFullySpecified: -49}
	algMLDSA87 = &Algorithm{Name: "ML-DSA-87", JWS: "ML-DSA-87", COSE: -50, Hash: 0, KeyType: "AKP", JWSFullySpecified: "ML-DSA-87", COSEFullySpecified: -50}
)

// okpAlgorithms maps a JWK crv member to its algorithm. The Edwards curves
// share one JWS name, so the curve is the only thing that tells them apart.
var okpAlgorithms = map[string]*Algorithm{
	"Ed25519": algEdDSA,
	"Ed448":   algEd448,
}

// akpAlgorithms maps an RFC 9964 AKP alg member to its algorithm.
var akpAlgorithms = map[string]*Algorithm{
	"ML-DSA-44": algMLDSA44,
	"ML-DSA-65": algMLDSA65,
	"ML-DSA-87": algMLDSA87,
}

var standardAlgorithms = []*Algorithm{algES256, algES384, algES512, algRS256, algRS384, algRS512, algEdDSA, algEd448, algMLDSA44, algMLDSA65, algMLDSA87}

// ECDSAComponentSize returns the expected byte size of each r/s component
// for the given curve. This is useful when converting between ASN.1 DER and
// raw r||s ECDSA signatures.
func ECDSAComponentSize(curve elliptic.Curve) int {
	return (curve.Params().BitSize + 7) / 8
}
