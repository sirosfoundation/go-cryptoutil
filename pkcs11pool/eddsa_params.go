//go:build !windows

package pkcs11pool

import "math/bits"

// CK_EDDSA_PARAMS is CKM_EDDSA's mechanism parameter, declared in PKCS#11
// v3.0 section 2.3.6 and carried into v3.2 section 6.3.16:
//
//	typedef struct CK_EDDSA_PARAMS {
//	  CK_BBOOL     phFlag;
//	  CK_ULONG     ulContextDataLen;
//	  CK_BYTE_PTR  pContextData;
//	} CK_EDDSA_PARAMS;
//
// v3.2 Table 73 marks it required for Ed448 and optional for Ed25519, where
// absence means pure mode.
//
// miekg/pkcs11 models no such type, so the struct is laid out here. That is
// possible only because every field this package needs is zero: phFlag
// false for pure mode, no context, and a NULL context pointer. A context
// string would need pContextData to point at memory the token can read, and
// the library copies a []byte parameter into an arena whose address it never
// hands back - so there is nothing a Go caller could point at. That is why
// Ed25519ctx is still refused.
//
// The one thing left to get right is the length, and the token is the judge
// of it: a module is dlopen'd into this process, so it was compiled for this
// process's C ABI, and a parameter of the wrong length is a parameter of the
// wrong shape. SoftHSMv3 refuses any ulParameterLen that is not
// sizeof(CK_EDDSA_PARAMS), which is what makes this testable rather than
// guessed - see pkcs11pool/TESTING.md and issue #73.

// ckULongSize is sizeof(CK_ULONG). Cryptoki's CK_ULONG is a C unsigned
// long, which on every ABI Go targets outside Windows is a pointer wide: 8
// bytes on an LP64 build, 4 on an ILP32 one.
const ckULongSize = bits.UintSize / 8

// eddsaParamsSize is sizeof(CK_EDDSA_PARAMS) under the C compiler's natural
// alignment: the one-byte phFlag padded out to the alignment of the CK_ULONG
// after it, that CK_ULONG, and a pointer of the same width again. 24 bytes
// on linux/amd64, which is the size SoftHSMv3 accepts and the only size it
// accepts.
const eddsaParamsSize = 3 * ckULongSize

// pureEdDSAParams returns the mechanism parameter for pure EdDSA with no
// context: phFlag CK_FALSE, ulContextDataLen 0, pContextData NULL. Every
// field is zero, so every byte is zero; the length is what carries the
// meaning.
func pureEdDSAParams() ([]byte, error) {
	return make([]byte, eddsaParamsSize), nil
}
