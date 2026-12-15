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

	// A session of the owner's, logged in and still open across Close.
	// Without one, a token-wide Logout taken on the owner's behalf leaves no
	// trace: GetSlotList answers while logged out, and a later NewWithCtx
	// simply logs in again, so both would pass with the ownership guard
	// removed.
	ownerSess, err := external.OpenSession(pool.slotID, pkcs11.CKF_SERIAL_SESSION|pkcs11.CKF_RW_SESSION)
	if err != nil {
		t.Fatalf("owner OpenSession: %v", err)
	}
	defer external.CloseSession(ownerSess)
	if err := external.Login(ownerSess, pkcs11.CKU_USER, cfg.PIN); err != nil && !isAlreadyLoggedIn(err) {
		t.Fatalf("owner Login: %v", err)
	}

	before, err := external.GetSessionInfo(ownerSess)
	if err != nil {
		t.Fatalf("owner GetSessionInfo: %v", err)
	}
	if before.State != pkcs11.CKS_RW_USER_FUNCTIONS {
		t.Fatalf("owner session is not logged in to begin with: state=%d", before.State)
	}

	if err := pool.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// C_Logout is token-wide: taking it would drop the owner's session out
	// of user functions even though the Pool never owned the login.
	after, err := external.GetSessionInfo(ownerSess)
	if err != nil {
		t.Fatalf("owner GetSessionInfo after Close: %v", err)
	}
	if after.State != before.State {
		t.Errorf("Close logged out a token it does not own: state %d -> %d", before.State, after.State)
	}

	// And C_Finalize is library-wide.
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
