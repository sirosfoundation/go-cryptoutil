package pkcs11pool

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"slices"
	"testing"

	"github.com/miekg/pkcs11"
)

// generateRSAKey creates an RSA key pair on the token and returns its public
// half. The pool has no RSA key generation of its own, so this goes through
// the context directly.
func generateRSAKey(t *testing.T, p *Pool, label string) *rsa.PublicKey {
	t.Helper()

	sess, err := p.Acquire(t.Context())
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	defer p.Release(sess)

	pubTemplate := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PUBLIC_KEY),
		pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, pkcs11.CKK_RSA),
		pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
		pkcs11.NewAttribute(pkcs11.CKA_VERIFY, true),
		pkcs11.NewAttribute(pkcs11.CKA_MODULUS_BITS, 2048),
		pkcs11.NewAttribute(pkcs11.CKA_PUBLIC_EXPONENT, []byte{1, 0, 1}),
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, label),
	}
	privTemplate := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PRIVATE_KEY),
		pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, pkcs11.CKK_RSA),
		pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
		pkcs11.NewAttribute(pkcs11.CKA_PRIVATE, true),
		pkcs11.NewAttribute(pkcs11.CKA_SIGN, true),
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, label),
	}

	pubHandle, _, err := p.ctx.GenerateKeyPair(sess,
		[]*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_RSA_PKCS_KEY_PAIR_GEN, nil)},
		pubTemplate, privTemplate)
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}

	pub, err := p.ExtractRSAPublicKey(sess, pubHandle)
	if err != nil {
		t.Fatalf("ExtractRSAPublicKey: %v", err)
	}
	return pub
}

// crypto.Signer's contract for an RSA key and a crypto.Hash opts is a PKCS#1
// v1.5 signature that rsa.VerifyPKCS1v15 accepts. CKM_RSA_PKCS pads and
// nothing else, so the DigestInfo has to be supplied; a bare digest produced
// a signature of the right length that verified nowhere.
func TestRSASignerVerifiesWithAStandardVerifier(t *testing.T) {
	cfg := testConfig(t)
	pool, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer pool.Close()

	pub := generateRSAKey(t, pool, "rsa-standard")
	signer, err := NewSigner(pool, KeyByLabel("rsa-standard"))
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	if got := signer.Algorithm(); got != "RS256" {
		t.Errorf("Algorithm() = %q, want RS256", got)
	}

	msg := []byte("the payload a relying party will verify")

	for name, hash := range map[string]crypto.Hash{
		"SHA-256": crypto.SHA256,
		"SHA-384": crypto.SHA384,
		"SHA-512": crypto.SHA512,
	} {
		t.Run(name, func(t *testing.T) {
			h := hash.New()
			h.Write(msg)
			digest := h.Sum(nil)

			sig, err := signer.Sign(nil, digest, hash)
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			if err := rsa.VerifyPKCS1v15(pub, hash, digest, sig); err != nil {
				t.Errorf("a standard verifier rejects the signature: %v", err)
			}

			// The shape this replaced: the bare digest, padded and nothing
			// more. Asserting it does NOT verify keeps the test honest.
			bare, err := signer.pool.signRawForTest(t, signer, digest)
			if err != nil {
				t.Fatalf("raw sign: %v", err)
			}
			if err := rsa.VerifyPKCS1v15(pub, hash, digest, bare); err == nil {
				t.Error("a bare-digest signature verified, so this test proves nothing")
			}
		})
	}
}

// signRawForTest signs the bare digest with CKM_RSA_PKCS, reproducing the
// behavior before the DigestInfo was added.
func (p *Pool) signRawForTest(t *testing.T, s *Signer, digest []byte) ([]byte, error) {
	t.Helper()
	sess, err := p.Acquire(t.Context())
	if err != nil {
		return nil, err
	}
	defer p.Release(sess)
	priv, err := p.FindPrivateKey(sess, s.sel)
	if err != nil {
		return nil, err
	}
	return p.SignRSAPKCS(sess, priv, digest)
}

func TestRSASignerRejectsPSSAndUnknownHash(t *testing.T) {
	digest := sha256.New().Sum(nil)

	if _, err := pkcs1v15DigestInfo(digest, &rsa.PSSOptions{Hash: crypto.SHA256}); err == nil {
		t.Error("RSA-PSS must be refused: CKM_RSA_PKCS cannot produce a PSS signature")
	}
	if _, err := pkcs1v15DigestInfo(digest, crypto.SHA1); err == nil {
		t.Error("SHA-1 must be refused")
	}
	if _, err := pkcs1v15DigestInfo(digest[:16], crypto.SHA256); err == nil {
		t.Error("a digest of the wrong length must be refused")
	}
	if _, err := pkcs1v15DigestInfo(digest, nil); err == nil {
		t.Error("nil opts must be refused")
	}
}

// sessionHandles returns the pool's handles, sorted, with every one returned.
func sessionHandles(t *testing.T, p *Pool) []pkcs11.SessionHandle {
	t.Helper()
	held := make([]pkcs11.SessionHandle, 0, p.PoolSize())
	for range p.PoolSize() {
		h, err := p.Acquire(t.Context())
		if err != nil {
			t.Fatalf("Acquire: %v", err)
		}
		held = append(held, h)
	}
	for _, h := range held {
		p.Release(h)
	}
	slices.Sort(held)
	return held
}

// A request the signer refuses must not cost a session.
//
// Sign recovers and retries on error, which is right for a broken session and
// wrong for a bad argument: nil options, a wrong-length digest or PSS options
// the signer cannot honor would close a healthy session, open and log in a
// replacement, and retry something that cannot succeed either time.
// Validation happens before checkout so the recovery path only ever sees
// session faults.
func TestARefusedRequestDoesNotReplaceASession(t *testing.T) {
	cfg := testConfig(t)
	pool, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer pool.Close()

	generateRSAKey(t, pool, "rsa-no-churn")
	signer, err := NewSigner(pool, KeyByLabel("rsa-no-churn"))
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}

	before := sessionHandles(t, pool)

	digest := sha256.New().Sum(nil)
	for name, call := range map[string]func() ([]byte, error){
		"nil options":       func() ([]byte, error) { return signer.Sign(nil, digest, nil) },
		"short digest":      func() ([]byte, error) { return signer.Sign(nil, digest[:16], crypto.SHA256) },
		"unsupported SHA-1": func() ([]byte, error) { return signer.Sign(nil, make([]byte, 20), crypto.SHA1) },
		// PSS itself is signed now, so the refusals are the requests it
		// cannot honor: a hash with no PSS mechanism, and parameters that
		// disagree with the digest actually handed over.
		"PSS with SHA-1": func() ([]byte, error) {
			return signer.Sign(nil, make([]byte, 20), &rsa.PSSOptions{Hash: crypto.SHA1})
		},
		"PSS hash disagrees with the digest": func() ([]byte, error) {
			return signer.Sign(nil, digest, &rsa.PSSOptions{Hash: crypto.SHA384})
		},
	} {
		if _, err := call(); err == nil {
			t.Errorf("%s: Sign succeeded, expected a refusal", name)
		}
	}

	after := sessionHandles(t, pool)
	if !slices.Equal(before, after) {
		t.Errorf("a refused request replaced a session: %v -> %v", before, after)
	}
}
