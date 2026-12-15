package pkcs11pool

import (
	"testing"

	"github.com/miekg/pkcs11"
)

// C_Initialize is library-wide. A process that already holds the module open
// cannot have the Pool initialize it again - the second call returns
// CKR_CRYPTOKI_ALREADY_INITIALIZED - so a Pool has to be able to run on a
// context somebody else owns.
func TestNewWithCtxSharesAnInitializedModule(t *testing.T) {
	cfg := testConfig(t)

	// Stand in for the other user of the module: a refcounted registry, a
	// second pool, any other PKCS#11 binding in the same process.
	external := pkcs11.New(cfg.ModulePath)
	if external == nil {
		t.Fatalf("failed to load module: %s", cfg.ModulePath)
	}
	if err := external.Initialize(); err != nil {
		t.Fatalf("external Initialize: %v", err)
	}
	defer external.Finalize()

	// New cannot: this is the failure the constructor below exists for.
	if _, err := New(cfg); err == nil {
		t.Error("New succeeded against an already-initialized module; the premise of NewWithCtx is gone")
	}

	pool, err := NewWithCtx(external, cfg)
	if err != nil {
		t.Fatalf("NewWithCtx: %v", err)
	}

	// It is a working pool, not just a constructed one.
	sess, err := pool.Acquire(t.Context())
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	pool.Release(sess)

	if err := pool.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Close must leave the module usable for its owner: no Finalize, and no
	// token-wide Logout taken on their behalf.
	if _, err := external.GetSlotList(true); err != nil {
		t.Errorf("Close finalized a module it does not own: %v", err)
	}

	second, err := NewWithCtx(external, cfg)
	if err != nil {
		t.Fatalf("the module is unusable after a borrowed pool closed: %v", err)
	}
	_ = second.Close()
}

func TestNewWithCtxRejectsNil(t *testing.T) {
	if _, err := NewWithCtx(nil, Config{}); err == nil {
		t.Error("a nil context must be refused")
	}
}
