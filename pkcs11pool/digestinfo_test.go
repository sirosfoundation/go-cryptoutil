package pkcs11pool

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"hash"
	"testing"
)

func digestOf(h hash.Hash, s string) []byte {
	h.Write([]byte(s))
	return h.Sum(nil)
}

// The proof that needs no HSM.
//
// CKM_RSA_PKCS applies PKCS#1 v1.5 padding and nothing else, which is exactly
// what rsa.SignPKCS1v15 does when handed crypto.Hash(0): it treats its input
// as an already-formed DigestInfo and only pads. Signing pkcs1v15DigestInfo's
// output that way therefore reproduces the token's mechanism bit for bit, and
// a standard verifier either accepts the result or the DigestInfo is wrong.
func TestPKCS1v15DigestInfoVerifiesAsAnRSASignature(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	for name, tc := range map[string]struct {
		hash   crypto.Hash
		digest []byte
	}{
		"SHA-256": {crypto.SHA256, digestOf(sha256.New(), "payload")},
		"SHA-384": {crypto.SHA384, digestOf(sha512.New384(), "payload")},
		"SHA-512": {crypto.SHA512, digestOf(sha512.New(), "payload")},
	} {
		t.Run(name, func(t *testing.T) {
			wrapped, err := pkcs1v15DigestInfo(tc.digest, tc.hash)
			if err != nil {
				t.Fatalf("pkcs1v15DigestInfo: %v", err)
			}

			// crypto.Hash(0): pad only, exactly as CKM_RSA_PKCS does.
			sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.Hash(0), wrapped)
			if err != nil {
				t.Fatalf("signing the DigestInfo: %v", err)
			}

			if err := rsa.VerifyPKCS1v15(&key.PublicKey, tc.hash, tc.digest, sig); err != nil {
				t.Errorf("a standard verifier rejects the signature: %v", err)
			}
		})
	}
}

// The other half: the bare digest - what the pool used to send - must NOT
// verify. Without this the test above could pass for a padding scheme that
// happens to be permissive.
func TestABareDigestDoesNotVerifyAsAnRSASignature(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	digest := digestOf(sha256.New(), "payload")
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.Hash(0), digest)
	if err != nil {
		t.Fatalf("signing the bare digest: %v", err)
	}

	if err := rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, digest, sig); err == nil {
		t.Error("a bare-digest signature verified; the DigestInfo would then be pointless")
	}
}
