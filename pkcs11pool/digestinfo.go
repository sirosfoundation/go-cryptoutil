package pkcs11pool

import (
	"crypto"
	"crypto/rsa"
	"fmt"
)

// CKM_RSA_PKCS applies PKCS#1 v1.5 PADDING and nothing else. The DigestInfo
// - the ASN.1 structure that names the hash algorithm alongside the digest -
// is the caller's to build. A bare digest signed with that mechanism yields a
// signature of the right length that no standard verifier accepts.
//
// RFC 8017 A.2.4. The prefixes are the same constants crypto/rsa carries.
var pkcs1v15DigestInfoPrefix = map[crypto.Hash][]byte{
	crypto.SHA256: {0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20},
	crypto.SHA384: {0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0x04, 0x30},
	crypto.SHA512: {0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40},
}

// pkcs1v15DigestInfo wraps digest in the DigestInfo that CKM_RSA_PKCS expects,
// choosing the prefix from opts.
func pkcs1v15DigestInfo(digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts == nil {
		return nil, fmt.Errorf("pkcs11pool: RSA signing needs crypto.SignerOpts naming the hash")
	}
	if _, isPSS := opts.(*rsa.PSSOptions); isPSS {
		// Padding a PSS-shaped input with CKM_RSA_PKCS would produce a
		// signature that is not PSS and not PKCS#1 v1.5. The mechanism for
		// PSS is CKM_RSA_PKCS_PSS, which this pool does not use.
		return nil, fmt.Errorf("pkcs11pool: RSA-PSS is not supported (signing uses CKM_RSA_PKCS)")
	}

	hash := opts.HashFunc()
	prefix, ok := pkcs1v15DigestInfoPrefix[hash]
	if !ok {
		return nil, fmt.Errorf("pkcs11pool: unsupported hash for RSA PKCS#1 v1.5: %v", hash)
	}
	if len(digest) != hash.Size() {
		return nil, fmt.Errorf("pkcs11pool: digest is %d bytes, %v needs %d", len(digest), hash, hash.Size())
	}

	out := make([]byte, 0, len(prefix)+len(digest))
	out = append(out, prefix...)
	out = append(out, digest...)
	return out, nil
}
