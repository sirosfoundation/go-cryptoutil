package pkcs11pool

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/miekg/pkcs11"
)

// sessionIsLive reports whether the module will still answer on sess.
//
// This is the whole point of the change: after C_Finalize the module
// answers CKR_CRYPTOKI_NOT_INITIALIZED to everything, so a session that
// still answers proves the module was not finalized under it.
func sessionIsLive(p *Pool, sess pkcs11.SessionHandle) bool {
	_, err := p.Ctx().GetSessionInfo(sess)
	return err == nil
}

// TestCloseDoesNotFinalizeUnderACheckedOutSession is the bug in #76.
//
// Close used to close the idle sessions, finalize, and return, while a
// caller was still holding one - so a signature in progress ran against a
// finalized module. There is no error for that; there is whatever the
// module does with memory it has freed.
func TestCloseDoesNotFinalizeUnderACheckedOutSession(t *testing.T) {
	pool, err := New(testConfig(t))
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	sess, err := pool.Acquire(context.Background())
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}

	closeErr := pool.Close()

	if !sessionIsLive(pool, sess) {
		t.Fatal("the module was finalized while a session was checked out")
	}
	if closeErr == nil {
		t.Fatal("Close must report that it could not finish, so a caller does not go on to finalize a shared module")
	}
	if !strings.Contains(closeErr.Error(), "still checked out") {
		t.Errorf("the error should say why it could not finish, got: %v", closeErr)
	}

	// And the teardown does happen, once the session is home.
	pool.Release(sess)
	if sessionIsLive(pool, sess) {
		t.Error("the last Release must finish the teardown Close deferred")
	}
	if err := pool.Close(); err != nil {
		t.Errorf("a Close after the teardown is done reports nil, got: %v", err)
	}
}

// TestAPoolThatIsClosedHandsOutNoMoreSessions. The teardown is deferred,
// not the refusal.
func TestAPoolThatIsClosedHandsOutNoMoreSessions(t *testing.T) {
	pool, err := New(testConfig(t))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	sess, err := pool.Acquire(context.Background())
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	t.Cleanup(func() { pool.Release(sess) })

	_ = pool.Close()

	if _, err := pool.Acquire(context.Background()); err == nil {
		t.Fatal("a closed pool must not hand out a session, even before the teardown runs")
	}
}

// TestCloseContextWaitsForTheSessionToComeBack: the variant for a caller
// that needs the module finalized before it returns.
func TestCloseContextWaitsForTheSessionToComeBack(t *testing.T) {
	pool, err := New(testConfig(t))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	sess, err := pool.Acquire(context.Background())
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}

	released := make(chan struct{})
	go func() {
		time.Sleep(50 * time.Millisecond)
		pool.Release(sess)
		close(released)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := pool.CloseContext(ctx); err != nil {
		t.Fatalf("CloseContext should wait and succeed: %v", err)
	}
	<-released
	if sessionIsLive(pool, sess) {
		t.Error("CloseContext returned before the module was finalized")
	}
}

// TestCloseContextGivesUpRatherThanFinalizing. The deadline is what bounds
// the wait; expiring it must not finalize anything, because the session is
// still out there being used.
func TestCloseContextGivesUpRatherThanFinalizing(t *testing.T) {
	pool, err := New(testConfig(t))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	sess, err := pool.Acquire(context.Background())
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	t.Cleanup(func() { pool.Release(sess) })

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	err = pool.CloseContext(ctx)
	if err == nil {
		t.Fatal("CloseContext must report that it gave up")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("the cause should be the deadline, got: %v", err)
	}
	if !sessionIsLive(pool, sess) {
		t.Error("giving up must leak the module rather than finalize it under a live session")
	}
}

// TestACallerWaitingForASessionIsWaitedFor. The count is taken before the
// receive, so a caller queued for a session is not one Close can step over.
func TestACallerWaitingForASessionIsWaitedFor(t *testing.T) {
	cfg := testConfig(t)
	cfg.PoolSize = 1
	pool, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	held, err := pool.Acquire(context.Background())
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}

	// A second caller queues for the only session.
	queued := make(chan pkcs11.SessionHandle, 1)
	go func() {
		s, err := pool.Acquire(context.Background())
		if err == nil {
			queued <- s
		} else {
			close(queued)
		}
	}()
	time.Sleep(50 * time.Millisecond)

	// The count is the property under test, and it has to be read
	// directly: a queued caller holds no session, so nothing else
	// distinguishes counting before the receive from counting after it.
	// Two here means the holder and the one waiting behind it.
	pool.mu.Lock()
	inUse := pool.inUse
	pool.mu.Unlock()
	if inUse != 2 {
		t.Fatalf("a caller queued for a session must be counted: in use = %d, want 2", inUse)
	}

	if err := pool.Close(); err == nil {
		t.Fatal("Close must defer while a caller is queued for a session")
	}
	if !sessionIsLive(pool, held) {
		t.Fatal("the module was finalized with a caller still queued")
	}

	pool.Release(held)
	if s, ok := <-queued; ok {
		pool.Release(s)
	}
}

// TestReleasingTwiceDoesNotPanic. A double Release is a caller bug, but it
// must not take the process with it - the channel is closed by then.
func TestReleasingTwiceDoesNotPanic(t *testing.T) {
	pool, err := New(testConfig(t))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	sess, err := pool.Acquire(context.Background())
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	_ = pool.Close()
	pool.Release(sess)
	pool.Release(sess) // the one that would send on a closed channel
}
