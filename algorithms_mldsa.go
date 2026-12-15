//go:build go1.27

package cryptoutil

import (
	"crypto"
	"crypto/mldsa"
)

// ML-DSA keys resolve to their parameter set's algorithm. Kept behind the
// same build tag as jwk_mldsa.go so the module still builds on Go 1.26,
// where crypto/mldsa does not exist.
func init() {
	akpPublicKeyAlgorithm = func(pub crypto.PublicKey) (*Algorithm, bool) {
		key, ok := pub.(*mldsa.PublicKey)
		if !ok || key == nil {
			return nil, false
		}
		params := key.Parameters()
		switch {
		case params == mldsa.MLDSA44():
			return algMLDSA44, true
		case params == mldsa.MLDSA65():
			return algMLDSA65, true
		case params == mldsa.MLDSA87():
			return algMLDSA87, true
		}
		// A parameter set this build does not know. Refusing is the only
		// safe answer: guessing one would mean signing under a name that
		// does not match the key.
		return nil, false
	}
}
