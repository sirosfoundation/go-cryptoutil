package pkcs11pool

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"testing"
)

// crypto.Signer's contract for an RSA key and *rsa.PSSOptions is a PSS
// signature that rsa.VerifyPSS accepts. CKM_RSA_PKCS_PSS takes the bare
// digest and carries the hash in its parameters, so the two have to agree -
// a mismatch is not something the token catches.
func TestRSAPSSSignerVerifiesWithAStandardVerifier(t *testing.T) {
	cfg := testConfig(t)
	pool, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer pool.Close()

	pub := generateRSAKey(t, pool, "rsa-pss")
	signer, err := NewSigner(pool, KeyByLabel("rsa-pss"))
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}

	message := []byte("a message to sign under PSS")

	for _, tc := range []struct {
		name   string
		hash   crypto.Hash
		digest []byte
	}{
		{name: "PS256", hash: crypto.SHA256, digest: sha256Sum(message)},
		{name: "PS384", hash: crypto.SHA384, digest: sha384Sum(message)},
		{name: "PS512", hash: crypto.SHA512, digest: sha512Sum(message)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := &rsa.PSSOptions{Hash: tc.hash, SaltLength: rsa.PSSSaltLengthEqualsHash}
			sig, err := signer.Sign(rand.Reader, tc.digest, opts)
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			if err := rsa.VerifyPSS(pub, tc.hash, tc.digest, sig, opts); err != nil {
				t.Fatalf("rsa.VerifyPSS rejected a signature from the token: %v", err)
			}

			// Without this the check above would pass for any signature the
			// token happened to produce over anything.
			other := sha256Sum([]byte("a different message"))
			if tc.hash != crypto.SHA256 {
				other = tc.digest[:len(tc.digest)-1]
				other = append(append([]byte(nil), other...), tc.digest[0]^0xff)
			}
			if err := rsa.VerifyPSS(pub, tc.hash, other, sig, opts); err == nil {
				t.Fatal("the signature verified over a digest it was not made over")
			}
		})
	}
}

// PSS and PKCS#1 v1.5 share one key, so the opts alone decide which a caller
// gets. A PSS signature must not verify as v1.5, or the two paths have been
// confused somewhere.
func TestRSAPSSAndPKCS1v15AreNotInterchangeable(t *testing.T) {
	cfg := testConfig(t)
	pool, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer pool.Close()

	pub := generateRSAKey(t, pool, "rsa-both")
	signer, err := NewSigner(pool, KeyByLabel("rsa-both"))
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}

	digest := sha256Sum([]byte("one message, two schemes"))
	pssOpts := &rsa.PSSOptions{Hash: crypto.SHA256, SaltLength: rsa.PSSSaltLengthEqualsHash}

	pssSig, err := signer.Sign(rand.Reader, digest, pssOpts)
	if err != nil {
		t.Fatalf("Sign PSS: %v", err)
	}
	v15Sig, err := signer.Sign(rand.Reader, digest, crypto.SHA256)
	if err != nil {
		t.Fatalf("Sign PKCS#1 v1.5: %v", err)
	}

	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest, pssSig); err == nil {
		t.Error("a PSS signature verified as PKCS#1 v1.5")
	}
	if err := rsa.VerifyPSS(pub, crypto.SHA256, digest, v15Sig, pssOpts); err == nil {
		t.Error("a PKCS#1 v1.5 signature verified as PSS")
	}
	// Both must still verify under their own scheme, so the test above is
	// not passing merely because signing broke.
	if err := rsa.VerifyPSS(pub, crypto.SHA256, digest, pssSig, pssOpts); err != nil {
		t.Errorf("the PSS signature did not verify as PSS: %v", err)
	}
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest, v15Sig); err != nil {
		t.Errorf("the v1.5 signature did not verify as v1.5: %v", err)
	}
}

func TestPSSMechanismRefusesBadRequests(t *testing.T) {
	sha256Digest := sha256Sum([]byte("x"))
	const modBits = 2048

	for _, tc := range []struct {
		name   string
		digest []byte
		opts   *rsa.PSSOptions
	}{
		{
			// The token would sign this happily, under parameters that say
			// SHA-384 while the bytes are a SHA-256 digest.
			name:   "digest length disagrees with the named hash",
			digest: sha256Digest,
			opts:   &rsa.PSSOptions{Hash: crypto.SHA384, SaltLength: rsa.PSSSaltLengthEqualsHash},
		},
		{
			name:   "no hash named",
			digest: sha256Digest,
			opts:   &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash},
		},
		{
			name:   "hash with no PSS mechanism",
			digest: make([]byte, 20),
			opts:   &rsa.PSSOptions{Hash: crypto.SHA1, SaltLength: rsa.PSSSaltLengthEqualsHash},
		},
		{
			name:   "negative salt length that is not a known sentinel",
			digest: sha256Digest,
			opts:   &rsa.PSSOptions{Hash: crypto.SHA256, SaltLength: -7},
		},
		{
			// crypto.Hash.Size panics for a hash that was never registered,
			// so this has to be refused by the supported-hash switch rather
			// than reached by a length check.
			name:   "a hash value that was never registered",
			digest: sha256Digest,
			opts:   &rsa.PSSOptions{Hash: crypto.Hash(255), SaltLength: rsa.PSSSaltLengthEqualsHash},
		},
		{
			// 2048-bit modulus, SHA-256: emLen 256, so the salt can be at
			// most 256-32-2 = 222 bytes. The token would refuse 223, and
			// Sign would read that refusal as a broken session.
			name:   "salt too large for the modulus",
			digest: sha256Digest,
			opts:   &rsa.PSSOptions{Hash: crypto.SHA256, SaltLength: 223},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := pssMechanism(tc.digest, tc.opts, modBits); err == nil {
				t.Fatal("accepted a request it must refuse")
			}
		})
	}
}

func TestPSSSaltLength(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   int
		hash crypto.Hash
		want uint
	}{
		// PKCS#11 needs a number, so Auto cannot mean "as large as possible"
		// here; the hash length is what RFC 7518's PS256/384/512 require.
		{name: "auto becomes the hash length", in: rsa.PSSSaltLengthAuto, hash: crypto.SHA256, want: 32},
		{name: "equals-hash becomes the hash length", in: rsa.PSSSaltLengthEqualsHash, hash: crypto.SHA384, want: 48},
		{name: "an explicit length is kept", in: 16, hash: crypto.SHA256, want: 16},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := pssSaltLength(&rsa.PSSOptions{SaltLength: tc.in, Hash: tc.hash}, tc.hash)
			if err != nil {
				t.Fatalf("pssSaltLength: %v", err)
			}
			if got != tc.want {
				t.Errorf("got %d, want %d", got, tc.want)
			}
		})
	}
}

func sha256Sum(b []byte) []byte { s := sha256.Sum256(b); return s[:] }
func sha384Sum(b []byte) []byte { s := sha512.Sum384(b); return s[:] }
func sha512Sum(b []byte) []byte { s := sha512.Sum512(b); return s[:] }

// The largest salt the key can take must still be accepted: an off-by-one in
// the bound would silently cap PSS below what RFC 8017 allows.
func TestPSSMechanismAcceptsTheLargestFittingSalt(t *testing.T) {
	const modBits = 2048
	maxSalt := (modBits-1+7)/8 - crypto.SHA256.Size() - 2
	if maxSalt != 222 {
		t.Fatalf("bound arithmetic drifted: got %d, want 222", maxSalt)
	}
	if _, err := pssMechanism(sha256Sum([]byte("x")), &rsa.PSSOptions{Hash: crypto.SHA256, SaltLength: maxSalt}, modBits); err != nil {
		t.Fatalf("refused the largest salt that fits: %v", err)
	}
}
