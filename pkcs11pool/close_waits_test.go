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

	// Read BEFORE waiting on released. An implementation that only marks
	// the pool closed and returns would still look finalized afterwards,
	// because the Release in that goroutine would have done the teardown
	// during the wait. The question is what was true when CloseContext
	// returned.
	if sessionIsLive(pool, sess) {
		t.Error("CloseContext returned before the module was finalized")
	}
	<-released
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
	// The count is the property under test, and it has to be read
	// directly: a queued caller holds no session, so nothing else
	// distinguishes counting before the receive from counting after it.
	// Two means the holder and the one waiting behind it.
	//
	// Waited for rather than slept for. A fixed delay is a guess about how
	// soon that goroutine reaches Acquire, and on a loaded runner it fails
	// a correct implementation; counting after the receive never reaches
	// two, so this still ends in the failure below.
	if inUse := waitForInUse(t, pool, 2); inUse != 2 {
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

// waitForInUse polls the in-use count until it reaches want or the wait runs
// out, and returns what it last saw. The timeout is generous because it only
// has to outlast scheduling: an implementation that never reaches want burns
// all of it once and fails the test, so a long bound costs nothing when the
// code is right.
func waitForInUse(t *testing.T, p *Pool, want int) int {
	t.Helper()

	deadline := time.Now().Add(5 * time.Second)
	for {
		p.mu.Lock()
		got := p.inUse
		p.mu.Unlock()
		if got == want || time.Now().After(deadline) {
			return got
		}
		time.Sleep(time.Millisecond)
	}
}

// A claim is not always a session. A caller queued for one holds a claim and
// no handle; when its context expires it gives that claim up through
// releaseCount, with nothing to put back on the channel. If it is the last
// claim, the teardown Close deferred has to run there. With the teardown
// only in Release, this order left a closed pool open forever.
//
// The queued caller is stood in for rather than run, because the order that
// matters cannot be scheduled from outside: it is the one where the holder
// releases after the queued caller has selected its cancellation and before
// it reaches releaseCount. Acquire takes the claim with exactly this
// increment before its receive, and the cancel path drops it with exactly
// this call, so the code under test is the real one.
func TestTheLastClaimFinishesTheTeardownEvenWithoutASession(t *testing.T) {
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

	// A second caller queues for the only session: counted, no handle.
	pool.mu.Lock()
	pool.inUse++
	pool.mu.Unlock()

	if err := pool.Close(); err == nil {
		t.Fatal("Close must defer while a session is out and a caller is queued")
	}

	// The holder goes home first. The queued caller is still counted, so
	// this must not tear down.
	pool.Release(held)
	if !sessionIsLive(pool, held) {
		t.Fatal("the module was finalized with a caller still queued")
	}

	// Now the queued caller gives up, holding no session. The claim it
	// drops is the only thing left that can finish the teardown.
	pool.releaseCount()

	if sessionIsLive(pool, held) {
		t.Error("the last claim went without finishing the teardown: the pool is closed and the module is still initialized")
	}
}
