package pkcs11pool

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"reflect"
	"strings"
	"sync"

	"github.com/miekg/pkcs11"
)

// Pool manages a pool of PKCS#11 sessions against a single token.
type Pool struct {
	cfg    Config
	ctx    *pkcs11.Ctx
	slotID uint
	pool   chan pkcs11.SessionHandle

	// ownsCtx records whether this Pool called C_Initialize. Only an owner
	// may finalize the module or log the token out, because both are
	// library- and token-wide rather than per-handle: doing either on a
	// context somebody else opened takes it away from them.
	ownsCtx bool

	mu     sync.Mutex
	closed bool

	// inUse counts the sessions that are checked out, and idle is
	// broadcast when it reaches zero. Close waits on them: finalizing the
	// module while a session is mid-C_Sign runs that signature against a
	// finalized module, which is not an error the caller can see - it is
	// whatever the module does with memory it has freed.
	//
	// The count is taken before the receive from pool, not after, so a
	// caller that is waiting for a session is already counted. Otherwise
	// Close could see zero, tear the pool down, and leave that caller
	// holding a session from a module that no longer exists.
	inUse int
	idle  *sync.Cond

	// tornDown records that the sessions are closed and the module is
	// finalized, which is what makes a second Close a no-op. It is
	// distinct from closed: a CloseContext whose wait expired leaves the
	// pool closed to new callers but not yet torn down.
	tornDown bool
}

// New creates a Pool by initializing the PKCS#11 module, discovering the slot,
// logging in, and opening PoolSize sessions.
func New(cfg Config) (*Pool, error) {
	ctx := pkcs11.New(cfg.ModulePath)
	if ctx == nil {
		return nil, fmt.Errorf("pkcs11pool: failed to load module: %s", cfg.ModulePath)
	}

	if err := ctx.Initialize(); err != nil {
		return nil, fmt.Errorf("pkcs11pool: initialize: %w", err)
	}

	p, err := newWithCtx(ctx, cfg, true)
	if err != nil {
		_ = ctx.Finalize()
		return nil, err
	}
	return p, nil
}

// NewWithCtx creates a Pool over a PKCS#11 context the caller owns and has
// already initialized. ModulePath is not used; every other Config field is.
//
// C_Initialize and C_Finalize are library-wide, so a process that opens one
// module from two places cannot have both of them call Initialize: the second
// gets CKR_CRYPTOKI_ALREADY_INITIALIZED. Use this constructor wherever the
// module is shared - typically behind a refcounted registry - and keep the
// context alive for as long as the Pool.
//
// Close then shuts the pool's own sessions and leaves the module and the
// token's login session alone.
func NewWithCtx(ctx *pkcs11.Ctx, cfg Config) (*Pool, error) {
	if ctx == nil {
		return nil, fmt.Errorf("pkcs11pool: nil PKCS#11 context")
	}
	return newWithCtx(ctx, cfg, false)
}

// newWithCtx discovers the slot, logs in and fills the session pool. It never
// finalizes ctx: New, which created it, cleans up on failure.
func newWithCtx(ctx *pkcs11.Ctx, cfg Config, ownsCtx bool) (*Pool, error) {
	slotID := cfg.SlotID
	if cfg.TokenLabel != "" {
		slots, err := ctx.GetSlotList(true)
		if err != nil {
			return nil, fmt.Errorf("pkcs11pool: get slot list: %w", err)
		}
		found := false
		for _, s := range slots {
			ti, err := ctx.GetTokenInfo(s)
			if err != nil {
				continue
			}
			if strings.TrimSpace(ti.Label) == cfg.TokenLabel {
				slotID = s
				found = true
				break
			}
		}
		if !found {
			return nil, fmt.Errorf("pkcs11pool: token with label %q not found", cfg.TokenLabel)
		}
	}

	poolSize := cfg.PoolSize
	if poolSize <= 0 {
		poolSize = 4
	}

	flags := uint(pkcs11.CKF_SERIAL_SESSION)
	if cfg.ReadWrite {
		flags |= pkcs11.CKF_RW_SESSION
	}

	// Open first session and login (login is per-token, shared across sessions).
	first, err := ctx.OpenSession(slotID, flags)
	if err != nil {
		return nil, fmt.Errorf("pkcs11pool: open session: %w", err)
	}

	if err := ctx.Login(first, pkcs11.CKU_USER, cfg.PIN); err != nil {
		if !isAlreadyLoggedIn(err) {
			_ = ctx.CloseSession(first)
			return nil, fmt.Errorf("pkcs11pool: login: %w", err)
		}
	}

	pool := make(chan pkcs11.SessionHandle, poolSize)
	pool <- first

	// Open remaining sessions (already logged in per-token).
	for i := 1; i < poolSize; i++ {
		sess, err := ctx.OpenSession(slotID, flags)
		if err != nil {
			// Log out first, while first is still a valid handle, and only
			// for a context this Pool owns - C_Logout is token-wide.
			if ownsCtx {
				_ = ctx.Logout(first)
			}
			// Then close every session exactly once. first is in the
			// channel, so the drain covers it; closing it again afterwards
			// would hand a second C_CloseSession to a handle the module is
			// free to have reissued to somebody else.
			close(pool)
			for s := range pool {
				_ = ctx.CloseSession(s)
			}
			return nil, fmt.Errorf("pkcs11pool: open pool session %d: %w", i, err)
		}
		pool <- sess
	}

	p := &Pool{
		cfg:     cfg,
		ctx:     ctx,
		slotID:  slotID,
		pool:    pool,
		ownsCtx: ownsCtx,
	}
	p.idle = sync.NewCond(&p.mu)
	return p, nil
}

// Acquire gets a session from the pool, respecting context cancellation.
//
// A caller that is waiting for a session counts as using one: the count is
// taken here, before the receive, so that Close waits for this caller too
// rather than tearing the module down while it is still in the queue.
func (p *Pool) Acquire(ctx context.Context) (pkcs11.SessionHandle, error) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return 0, fmt.Errorf("pkcs11pool: pool is closed")
	}
	p.inUse++
	p.mu.Unlock()

	select {
	case sess, ok := <-p.pool:
		if !ok {
			p.releaseCount()
			return 0, fmt.Errorf("pkcs11pool: pool is closed")
		}
		return sess, nil
	case <-ctx.Done():
		p.releaseCount()
		return 0, ctx.Err()
	}
}

// releaseCount drops this caller's claim on the pool and wakes Close when
// the last one goes. Separate from Release because a caller that never got
// a session has a claim to drop and no handle to give back.
func (p *Pool) releaseCount() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.dropClaimLocked()
}

// dropClaimLocked decrements the in-use count and, when the last claim
// goes, finishes a teardown Close had to defer. The floor at zero keeps a
// double Release - which is a caller bug, not this package's - from making
// Close wait for a session that is already back.
//
// The teardown belongs HERE rather than in Release, because a claim is not
// always a session. A caller queued for one holds a claim and no handle, and
// gives it up through releaseCount when its context expires. With the
// teardown in Release only, this order left a closed pool open forever: the
// holder releases, sees the queued caller still counted and defers; the
// queued caller then gives up, reaches zero, and had nothing to run.
func (p *Pool) dropClaimLocked() {
	if p.inUse > 0 {
		p.inUse--
	}
	if p.inUse != 0 {
		return
	}
	if p.closed && !p.tornDown {
		p.tearDownLocked()
	}
	p.idle.Broadcast()
}

// Release returns a session to the pool.
//
// Safe to call after Close has been asked for: the session goes back on the
// channel as usual, and Close - which is waiting for exactly this - closes
// it with the rest. It is not closed here, because the handle belongs to a
// module Close is about to finalize and disposing of it twice is worse than
// late.
func (p *Pool) Release(sess pkcs11.SessionHandle) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.tornDown {
		// The teardown already ran, so the channel is closed and sending
		// to it would panic. This handle is one no Acquire issued - a
		// double Release, or one for a session from somewhere else - so
		// dispose of it directly. On a pool that finalized its own
		// context that is a no-op; on a borrowed one the session really
		// is closed. Either way it is not leaked back into a pool that
		// no longer exists.
		if p.ctx != nil {
			_ = p.ctx.CloseSession(sess)
		}
		p.dropClaimLocked()
		return
	}

	// The send cannot block: the channel holds PoolSize and no more
	// sessions than that exist. It happens before the claim is dropped so
	// that a teardown triggered by that drop drains this session too.
	p.pool <- sess
	p.dropClaimLocked()
}

// RecoverSession replaces a broken session with a fresh one.
// Opens a new session first, then closes the broken one, so the pool
// never loses a slot.
func (p *Pool) RecoverSession(broken pkcs11.SessionHandle) (pkcs11.SessionHandle, error) {
	flags := uint(pkcs11.CKF_SERIAL_SESSION)
	if p.cfg.ReadWrite {
		flags |= pkcs11.CKF_RW_SESSION
	}

	sess, err := p.ctx.OpenSession(p.slotID, flags)
	if err != nil {
		return 0, fmt.Errorf("pkcs11pool: recover session: %w", err)
	}
	// Login is per-token; re-login tolerates CKR_USER_ALREADY_LOGGED_IN.
	if err := p.ctx.Login(sess, pkcs11.CKU_USER, p.cfg.PIN); err != nil {
		if !isAlreadyLoggedIn(err) {
			_ = p.ctx.CloseSession(sess)
			return 0, fmt.Errorf("pkcs11pool: recover login: %w", err)
		}
	}
	// Close broken session after replacement is ready.
	_ = p.ctx.CloseSession(broken)
	return sess, nil
}

// waitForSessionsLocked blocks until no session is checked out, or until
// ctx is done. The caller holds p.mu, and [sync.Cond.Wait] releases it for
// the duration of the wait.
func (p *Pool) waitForSessionsLocked(ctx context.Context) error {
	if p.inUse == 0 {
		return nil
	}

	// sync.Cond takes no deadline, so a watcher broadcasts when ctx is
	// done and the loop below notices. done ends the watcher on the way
	// out, so a Close with a context that never fires leaves nothing
	// running behind it.
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			p.mu.Lock()
			p.idle.Broadcast()
			p.mu.Unlock()
		case <-done:
		}
	}()

	for p.inUse > 0 {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("pkcs11pool: %d session(s) still checked out, so nothing was closed or finalized: %w", p.inUse, err)
		}
		p.idle.Wait()
	}
	return nil
}

// Close closes the pool's sessions and releases the PKCS#11 context.
//
// It never finalizes the module while a session is checked out. A session
// that is still out is one a caller may be signing with, and finalizing
// underneath it runs that signature against a finalized module - not an
// error anyone can see, but whatever the module does with memory it has
// freed. That is the bug this guards.
//
// Close does not wait for those sessions, because releasing one after
// Close is a documented use of this pool and waiting here would deadlock a
// caller doing exactly that from one goroutine. Instead the teardown is
// deferred: the pool stops handing out sessions, and the last [Pool.Release]
// closes the rest and finalizes.
//
// When that happens Close returns an error naming how many sessions were
// still out, so a caller about to finalize a shared module - the case
// [NewWithCtx] creates - can tell that it must not. A caller that wants to
// wait for the teardown instead uses [Pool.CloseContext].
//
// Close is safe to call twice; once the teardown is done it returns nil.
func (p *Pool) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.tornDown {
		return nil
	}
	p.closed = true

	if p.inUse > 0 {
		return fmt.Errorf("pkcs11pool: %d session(s) still checked out, so the module was not finalized; it will be when the last one is released", p.inUse)
	}
	p.tearDownLocked()
	return nil
}

// CloseContext is [Pool.Close] for a caller that needs the teardown to have
// happened before it returns - one that is about to finalize a shared
// module, unload the library, or exit.
//
// It waits for the checked-out sessions to come back, which means another
// goroutine must be releasing them: waiting for a session this goroutine
// holds would wait forever, and ctx is what bounds that mistake.
//
// If ctx is done first, nothing is closed, finalized or logged out, and the
// error says how many sessions were still out. That leaks the module rather
// than pulling it out from under a caller still using it - a leaked module
// holds memory, a finalized one corrupts it.
//
// The pool is marked closed either way, so no further Acquire succeeds, and
// the deferred teardown in Release still runs.
func (p *Pool) CloseContext(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.tornDown {
		return nil
	}
	p.closed = true

	if err := p.waitForSessionsLocked(ctx); err != nil {
		return err
	}
	if p.tornDown {
		// A Release that finished while this call was waiting already
		// did it.
		return nil
	}
	p.tearDownLocked()
	return nil
}

// tearDownLocked closes every session, logs out and finalizes. The caller
// holds p.mu and has established that no session is checked out, which is
// what makes finalizing safe.
func (p *Pool) tearDownLocked() {
	p.tornDown = true

	close(p.pool)
	var firstSess pkcs11.SessionHandle
	var hasFirst bool
	for s := range p.pool {
		if !hasFirst {
			firstSess = s
			hasFirst = true
			continue
		}
		_ = p.ctx.CloseSession(s)
	}
	// Logout using a valid session before closing it - but only for a
	// context this Pool owns. C_Logout is token-wide, so logging out of a
	// shared module would end every other session's login too.
	if hasFirst {
		if p.ownsCtx {
			_ = p.ctx.Logout(firstSess)
		}
		_ = p.ctx.CloseSession(firstSess)
	}
	if p.ownsCtx {
		_ = p.ctx.Finalize()
	}
}

// Ctx returns the underlying PKCS#11 context for advanced operations.
func (p *Pool) Ctx() *pkcs11.Ctx {
	return p.ctx
}

// PoolSize returns the pool capacity.
func (p *Pool) PoolSize() int {
	return cap(p.pool)
}

// --- Key lookup ---

// FindPrivateKey locates a private key by selector in the given session.
func (p *Pool) FindPrivateKey(session pkcs11.SessionHandle, sel KeySelector) (pkcs11.ObjectHandle, error) {
	template := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PRIVATE_KEY),
	}
	if sel.Label != "" {
		template = append(template, pkcs11.NewAttribute(pkcs11.CKA_LABEL, sel.Label))
	}
	if sel.ID != nil {
		template = append(template, pkcs11.NewAttribute(pkcs11.CKA_ID, sel.ID))
	}

	if err := p.ctx.FindObjectsInit(session, template); err != nil {
		return 0, fmt.Errorf("pkcs11pool: find init (private): %w", err)
	}
	defer p.ctx.FindObjectsFinal(session) //nolint:errcheck

	handles, _, err := p.ctx.FindObjects(session, 1)
	if err != nil {
		return 0, fmt.Errorf("pkcs11pool: find objects (private): %w", err)
	}
	if len(handles) == 0 {
		return 0, fmt.Errorf("pkcs11pool: private key not found (label=%q, id=%x)", sel.Label, sel.ID)
	}
	return handles[0], nil
}

// FindPublicKey locates a public key by selector in the given session.
func (p *Pool) FindPublicKey(session pkcs11.SessionHandle, sel KeySelector) (pkcs11.ObjectHandle, error) {
	template := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PUBLIC_KEY),
	}
	if sel.Label != "" {
		template = append(template, pkcs11.NewAttribute(pkcs11.CKA_LABEL, sel.Label))
	}
	if sel.ID != nil {
		template = append(template, pkcs11.NewAttribute(pkcs11.CKA_ID, sel.ID))
	}

	if err := p.ctx.FindObjectsInit(session, template); err != nil {
		return 0, fmt.Errorf("pkcs11pool: find init (public): %w", err)
	}
	defer p.ctx.FindObjectsFinal(session) //nolint:errcheck

	handles, _, err := p.ctx.FindObjects(session, 1)
	if err != nil {
		return 0, fmt.Errorf("pkcs11pool: find objects (public): %w", err)
	}
	if len(handles) == 0 {
		return 0, fmt.Errorf("pkcs11pool: public key not found (label=%q, id=%x)", sel.Label, sel.ID)
	}
	return handles[0], nil
}

// FindCertificate locates an X.509 certificate object by selector in the given
// session.
//
// Unlike FindPrivateKey and FindPublicKey, which return the first match, this
// refuses an ambiguous selector. A caller asking for "the signing certificate"
// gets either the one it meant or an error: silently picking the first of
// several, and so signing under a certificate that does not match the key,
// is a worse outcome than a clear failure. An empty selector matches every
// certificate on the token and is refused for the same reason.
func (p *Pool) FindCertificate(session pkcs11.SessionHandle, sel KeySelector) (pkcs11.ObjectHandle, error) {
	// Refuse before searching, not after counting matches. A token holding
	// exactly one certificate would otherwise let an unset selector - a
	// zero KeySelector, KeyByLabel("") or KeyByID(nil) - pick that one, and
	// the same code would start failing the day a second certificate is
	// loaded. "Whatever is on the token" is never an answer to "which
	// certificate".
	if sel.Label == "" && sel.ID == nil {
		return 0, errors.New("pkcs11pool: certificate selector is empty; give a label, an ID, or both")
	}

	template := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_CERTIFICATE),
		pkcs11.NewAttribute(pkcs11.CKA_CERTIFICATE_TYPE, pkcs11.CKC_X_509),
	}
	if sel.Label != "" {
		template = append(template, pkcs11.NewAttribute(pkcs11.CKA_LABEL, sel.Label))
	}
	if sel.ID != nil {
		template = append(template, pkcs11.NewAttribute(pkcs11.CKA_ID, sel.ID))
	}

	if err := p.ctx.FindObjectsInit(session, template); err != nil {
		return 0, fmt.Errorf("pkcs11pool: find init (certificate): %w", err)
	}
	defer p.ctx.FindObjectsFinal(session) //nolint:errcheck

	// Collect up to two: the second is read only to detect ambiguity.
	handles, err := collectUpTo(2, p.finder(session))
	if err != nil {
		return 0, fmt.Errorf("pkcs11pool: find objects (certificate): %w", err)
	}

	switch len(handles) {
	case 0:
		return 0, fmt.Errorf("pkcs11pool: certificate not found (label=%q, id=%x)", sel.Label, sel.ID)
	case 1:
		return handles[0], nil
	default:
		return 0, fmt.Errorf("pkcs11pool: certificate selector matches more than one certificate (label=%q, id=%x); narrow it", sel.Label, sel.ID)
	}
}

// finder adapts C_FindObjects on this session to the shape collectUpTo wants.
func (p *Pool) finder(session pkcs11.SessionHandle) func(int) ([]pkcs11.ObjectHandle, error) {
	return func(max int) ([]pkcs11.ObjectHandle, error) {
		handles, _, err := p.ctx.FindObjects(session, max)
		return handles, err
	}
}

// collectUpTo gathers at most n handles from a search that has already been
// initialised with C_FindObjectsInit.
//
// C_FindObjects returns at most the number asked for, and returning fewer
// does NOT mean no more match: a module is free to hand matches over in
// batches, and the search is finished only when a call comes back empty.
// Asking once for two and getting one would call an ambiguous selector
// unique - which, for a caller that then proves one key and signs with
// whatever a later lookup finds, is the whole bug.
//
// Lives here, shared, because that reasoning is subtle enough that a second
// copy is a second chance to get it wrong.
func collectUpTo(n int, next func(max int) ([]pkcs11.ObjectHandle, error)) ([]pkcs11.ObjectHandle, error) {
	var handles []pkcs11.ObjectHandle
	for len(handles) < n {
		batch, err := next(n - len(handles))
		if err != nil {
			return nil, err
		}
		if len(batch) == 0 {
			break
		}
		handles = append(handles, batch...)
	}
	return handles, nil
}

// ExtractCertificate reads CKA_VALUE from a certificate object and parses the
// DER it holds.
func (p *Pool) ExtractCertificate(session pkcs11.SessionHandle, handle pkcs11.ObjectHandle) (*x509.Certificate, error) {
	attrs, err := p.ctx.GetAttributeValue(session, handle, []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_VALUE, nil),
	})
	if err != nil {
		return nil, fmt.Errorf("pkcs11pool: read CKA_VALUE: %w", err)
	}
	if len(attrs) == 0 || len(attrs[0].Value) == 0 {
		return nil, errors.New("pkcs11pool: certificate object carries an empty CKA_VALUE")
	}
	cert, err := x509.ParseCertificate(attrs[0].Value)
	if err != nil {
		return nil, fmt.Errorf("pkcs11pool: parse certificate: %w", err)
	}
	return cert, nil
}

// GetCertificate finds a certificate on the token by selector and returns it
// parsed, acquiring and releasing a session of its own.
//
// This is the counterpart of NewSigner for callers that read their signing
// certificate from the token rather than from a file: pair it with
// KeyByID(sel.ID) to get the certificate issued for that key.
func (p *Pool) GetCertificate(ctx context.Context, sel KeySelector) (*x509.Certificate, error) {
	session, err := p.Acquire(ctx)
	if err != nil {
		return nil, fmt.Errorf("pkcs11pool: acquire session: %w", err)
	}
	defer p.Release(session)

	handle, err := p.FindCertificate(session, sel)
	if err != nil {
		return nil, err
	}
	return p.ExtractCertificate(session, handle)
}

// GetCertificateForKey returns the certificate the selector names, but only
// after checking that it actually belongs to the key on the token: it reads
// the public key of the key pair the certificate is bound to and refuses
// unless that key is the one inside the certificate.
//
// This is the form to reach for when the certificate will be presented
// alongside a signature. A signer that pairs a key with someone else's
// certificate produces signatures that cannot verify, and the mismatch is
// otherwise only discovered by whoever tries to verify them.
//
// It refuses rather than guesses in every case where the check cannot be
// made: when the certificate carries no CKA_ID, when no public key on the
// token has that CKA_ID, and when the two public keys cannot be compared.
//
// The key is found by the certificate's own CKA_ID rather than by the
// selector, because PKCS#11 binds a certificate to its key pair through that
// attribute, and a caller's selector may well carry the certificate's label
// rather than the key's.
//
// This requires a CKO_PUBLIC_KEY object on the token. Plenty of tokens keep
// only the private key - a YubiHSM among them - and there this refuses a
// certificate that is perfectly good. A caller that already holds the signer
// should use GetCertificateFor with signer.Public() instead: it checks the
// certificate against the key that will actually sign, and needs no public
// key object at all.
func (p *Pool) GetCertificateForKey(ctx context.Context, sel KeySelector) (*x509.Certificate, error) {
	session, err := p.Acquire(ctx)
	if err != nil {
		return nil, fmt.Errorf("pkcs11pool: acquire session: %w", err)
	}
	defer p.Release(session)

	certHandle, err := p.FindCertificate(session, sel)
	if err != nil {
		return nil, err
	}
	cert, err := p.ExtractCertificate(session, certHandle)
	if err != nil {
		return nil, err
	}

	keyID, err := p.readObjectID(session, certHandle)
	if err != nil {
		return nil, fmt.Errorf("pkcs11pool: read the certificate's CKA_ID: %w", err)
	}
	if len(keyID) == 0 {
		return nil, fmt.Errorf("pkcs11pool: certificate (subject %q) carries no CKA_ID, so the key it belongs to cannot be identified", cert.Subject)
	}

	pubHandle, err := p.FindPublicKey(session, KeyByID(keyID))
	if err != nil {
		return nil, fmt.Errorf("pkcs11pool: no public key on the token carries the certificate's CKA_ID (%x), so the certificate cannot be checked against its key: %w", keyID, err)
	}
	pub, err := p.ExtractPublicKey(session, pubHandle)
	if err != nil {
		return nil, fmt.Errorf("pkcs11pool: read the public key with CKA_ID %x: %w", keyID, err)
	}

	if !publicKeysEqual(cert.PublicKey, pub) {
		return nil, fmt.Errorf("pkcs11pool: the certificate with CKA_ID %x does not belong to the key with that CKA_ID: the public keys differ", keyID)
	}
	return cert, nil
}

// GetCertificateFor returns the certificate the selector names, but only if
// it certifies pub - the key the caller is going to sign with.
//
// This is the form to prefer. It asks the question that actually matters,
// "does this certificate certify the key I sign with", rather than the proxy
// question GetCertificateForKey asks, and it reads nothing from the token
// beyond the certificate itself, so it works on tokens that expose no
// CKO_PUBLIC_KEY object. Pass signer.Public() from the Signer that will
// produce the signatures.
//
// It refuses when the keys differ and when they cannot be compared.
func (p *Pool) GetCertificateFor(ctx context.Context, sel KeySelector, pub crypto.PublicKey) (*x509.Certificate, error) {
	if nilPublicKey(pub) {
		return nil, errors.New("pkcs11pool: no public key given to check the certificate against")
	}

	session, err := p.Acquire(ctx)
	if err != nil {
		return nil, fmt.Errorf("pkcs11pool: acquire session: %w", err)
	}
	defer p.Release(session)

	certHandle, err := p.FindCertificate(session, sel)
	if err != nil {
		return nil, err
	}
	cert, err := p.ExtractCertificate(session, certHandle)
	if err != nil {
		return nil, err
	}

	if !publicKeysEqual(cert.PublicKey, pub) {
		return nil, fmt.Errorf("pkcs11pool: the certificate (subject %q) does not certify the given key", cert.Subject)
	}
	return cert, nil
}

// readObjectID reads CKA_ID from any object.
func (p *Pool) readObjectID(session pkcs11.SessionHandle, handle pkcs11.ObjectHandle) ([]byte, error) {
	attrs, err := p.ctx.GetAttributeValue(session, handle, []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_ID, nil),
	})
	if err != nil {
		return nil, err
	}
	if len(attrs) == 0 {
		return nil, nil
	}
	return attrs[0].Value, nil
}

// publicKeysEqual reports whether two public keys are the same key.
//
// It answers false when the keys cannot be compared at all - a type with no
// Equal method - so that a caller which refuses on false also refuses on
// "cannot tell", rather than treating an unanswerable question as a match.
func publicKeysEqual(a, b crypto.PublicKey) bool {
	// A typed nil has to go before the Equal call, not after. Equal starts by
	// asserting its argument to its own concrete type, which a typed nil
	// satisfies, and then reads a field through the nil pointer.
	if nilPublicKey(a) || nilPublicKey(b) {
		return false
	}

	type comparablePublicKey interface {
		Equal(crypto.PublicKey) bool
	}
	ak, ok := a.(comparablePublicKey)
	if !ok {
		return false
	}
	return ak.Equal(b)
}

// nilPublicKey reports whether k holds no key, a typed nil included.
//
// A (*ecdsa.PublicKey)(nil) placed in a crypto.PublicKey is not == nil: the
// interface carries a type, so the comparison is false and the value reaches
// code that dereferences it.
func nilPublicKey(k crypto.PublicKey) bool {
	if k == nil {
		return true
	}
	switch v := reflect.ValueOf(k); v.Kind() {
	case reflect.Pointer, reflect.Interface, reflect.Map, reflect.Slice, reflect.Func, reflect.Chan:
		return v.IsNil()
	default:
		return false
	}
}

// --- Public key extraction ---

// KeyType returns the CKA_KEY_TYPE of an object.
func (p *Pool) KeyType(session pkcs11.SessionHandle, handle pkcs11.ObjectHandle) (uint, error) {
	attrs, err := p.ctx.GetAttributeValue(session, handle, []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, nil),
	})
	if err != nil {
		return 0, fmt.Errorf("pkcs11pool: get key type: %w", err)
	}
	return bytesToUint(attrs[0].Value), nil
}

// ExtractECPublicKey reads an EC public key from the token.
func (p *Pool) ExtractECPublicKey(session pkcs11.SessionHandle, handle pkcs11.ObjectHandle) (*ecdsa.PublicKey, error) {
	attrs, err := p.ctx.GetAttributeValue(session, handle, []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_EC_POINT, nil),
		pkcs11.NewAttribute(pkcs11.CKA_EC_PARAMS, nil),
	})
	if err != nil {
		return nil, fmt.Errorf("pkcs11pool: get EC attrs: %w", err)
	}

	curveName, err := oidToCurveName(attrs[1].Value)
	if err != nil {
		return nil, err
	}
	curve, err := parseCurve(curveName)
	if err != nil {
		return nil, err
	}

	ecPoint := attrs[0].Value
	if len(ecPoint) == 0 {
		return nil, fmt.Errorf("pkcs11pool: empty EC_POINT")
	}

	// PKCS#11 may wrap the EC point in an ASN.1 OCTET STRING. Unwrap if needed.
	ecPoint = unwrapECPoint(ecPoint, curve)

	keyLen := (curve.Params().BitSize + 7) / 8
	expectedLen := 1 + 2*keyLen
	if len(ecPoint) != expectedLen || ecPoint[0] != 0x04 {
		return nil, fmt.Errorf("pkcs11pool: invalid EC point: len=%d, expected=%d", len(ecPoint), expectedLen)
	}

	x := new(big.Int).SetBytes(ecPoint[1 : 1+keyLen])
	y := new(big.Int).SetBytes(ecPoint[1+keyLen:])

	return &ecdsa.PublicKey{Curve: curve, X: x, Y: y}, nil
}

// ExtractRSAPublicKey reads an RSA public key from the token.
func (p *Pool) ExtractRSAPublicKey(session pkcs11.SessionHandle, handle pkcs11.ObjectHandle) (*rsa.PublicKey, error) {
	attrs, err := p.ctx.GetAttributeValue(session, handle, []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_MODULUS, nil),
		pkcs11.NewAttribute(pkcs11.CKA_PUBLIC_EXPONENT, nil),
	})
	if err != nil {
		return nil, fmt.Errorf("pkcs11pool: get RSA attrs: %w", err)
	}

	n := new(big.Int).SetBytes(attrs[0].Value)
	e := int(new(big.Int).SetBytes(attrs[1].Value).Int64())

	return &rsa.PublicKey{N: n, E: e}, nil
}

// ExtractPublicKey reads either an EC or RSA public key based on the key type.
func (p *Pool) ExtractPublicKey(session pkcs11.SessionHandle, handle pkcs11.ObjectHandle) (crypto.PublicKey, error) {
	kt, err := p.KeyType(session, handle)
	if err != nil {
		return nil, err
	}
	switch kt {
	case pkcs11.CKK_EC:
		return p.ExtractECPublicKey(session, handle)
	case pkcs11.CKK_RSA:
		return p.ExtractRSAPublicKey(session, handle)
	case ckkECEdwards:
		// The curve is dropped here because this signature has nowhere to
		// put it. That costs nothing for Ed25519, which comes back as a
		// typed ed25519.PublicKey, but an Ed448 key is raw bytes that no
		// longer say which curve they are from. A caller that needs to know
		// calls ExtractEdwardsPublicKey, which returns the curve alongside;
		// Signer does exactly that.
		pub, _, err := p.ExtractEdwardsPublicKey(session, handle)
		return pub, err
	default:
		return nil, fmt.Errorf("pkcs11pool: unsupported key type: %d", kt)
	}
}

// --- EC point helpers ---

// ReadECPoint reads and unwraps an EC point, returning compressed form.
func (p *Pool) ReadECPoint(session pkcs11.SessionHandle, handle pkcs11.ObjectHandle, curveName string) ([]byte, error) {
	attrs, err := p.ctx.GetAttributeValue(session, handle, []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_EC_POINT, nil),
	})
	if err != nil {
		return nil, fmt.Errorf("pkcs11pool: get EC point: %w", err)
	}
	if len(attrs) == 0 || len(attrs[0].Value) == 0 {
		return nil, fmt.Errorf("pkcs11pool: empty EC point")
	}

	curve, err := parseCurve(curveName)
	if err != nil {
		return nil, err
	}

	ecPoint := unwrapECPoint(attrs[0].Value, curve)

	x, y := elliptic.Unmarshal(curve, ecPoint) //nolint:staticcheck
	if x == nil {
		return nil, fmt.Errorf("pkcs11pool: invalid EC point (len=%d)", len(ecPoint))
	}

	return elliptic.MarshalCompressed(curve, x, y), nil
}

// GetKeyCurve reads CKA_EC_PARAMS and returns the curve name (e.g. "P-256").
func (p *Pool) GetKeyCurve(session pkcs11.SessionHandle, handle pkcs11.ObjectHandle) (string, error) {
	attrs, err := p.ctx.GetAttributeValue(session, handle, []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_EC_PARAMS, nil),
	})
	if err != nil {
		return "", fmt.Errorf("pkcs11pool: get EC params: %w", err)
	}
	if len(attrs) == 0 || len(attrs[0].Value) == 0 {
		return "", fmt.Errorf("pkcs11pool: empty EC params")
	}
	return oidToCurveName(attrs[0].Value)
}

// --- Signing ---

// SignECDSA signs a pre-hashed digest using CKM_ECDSA and returns ASN.1 DER.
func (p *Pool) SignECDSA(session pkcs11.SessionHandle, privKey pkcs11.ObjectHandle, digest []byte) ([]byte, error) {
	if err := p.ctx.SignInit(session, []*pkcs11.Mechanism{
		pkcs11.NewMechanism(pkcs11.CKM_ECDSA, nil),
	}, privKey); err != nil {
		return nil, fmt.Errorf("pkcs11pool: SignInit: %w", err)
	}

	rawSig, err := p.ctx.Sign(session, digest)
	if err != nil {
		return nil, fmt.Errorf("pkcs11pool: Sign: %w", err)
	}

	return RawSigToASN1(rawSig)
}

// SignECDSAForCurve is SignECDSA with the key's curve known, which makes the
// raw-versus-DER decision exact instead of a length heuristic.
func (p *Pool) SignECDSAForCurve(session pkcs11.SessionHandle, privKey pkcs11.ObjectHandle, digest []byte, curve elliptic.Curve) ([]byte, error) {
	if err := p.ctx.SignInit(session, []*pkcs11.Mechanism{
		pkcs11.NewMechanism(pkcs11.CKM_ECDSA, nil),
	}, privKey); err != nil {
		return nil, fmt.Errorf("pkcs11pool: SignInit: %w", err)
	}

	rawSig, err := p.ctx.Sign(session, digest)
	if err != nil {
		return nil, fmt.Errorf("pkcs11pool: Sign: %w", err)
	}

	return RawSigToASN1ForCurve(rawSig, curve)
}

// SignRSAPKCS signs a pre-hashed digest using CKM_RSA_PKCS.
func (p *Pool) SignRSAPKCS(session pkcs11.SessionHandle, privKey pkcs11.ObjectHandle, digest []byte) ([]byte, error) {
	if err := p.ctx.SignInit(session, []*pkcs11.Mechanism{
		pkcs11.NewMechanism(pkcs11.CKM_RSA_PKCS, nil),
	}, privKey); err != nil {
		return nil, fmt.Errorf("pkcs11pool: RSA SignInit: %w", err)
	}

	sig, err := p.ctx.Sign(session, digest)
	if err != nil {
		return nil, fmt.Errorf("pkcs11pool: RSA Sign: %w", err)
	}
	return sig, nil
}

// --- Key generation ---

// GenerateECKey creates a new EC key pair on the token.
// Returns the kid (hex-encoded SHA-256 prefix of the compressed public key)
// and the compressed public key bytes.
func (p *Pool) GenerateECKey(ctx context.Context, curveName string) (string, []byte, error) {
	session, err := p.Acquire(ctx)
	if err != nil {
		return "", nil, fmt.Errorf("pkcs11pool: acquire session: %w", err)
	}
	defer p.Release(session)

	oid, err := curveOID(curveName)
	if err != nil {
		return "", nil, err
	}
	derOID, err := asn1.Marshal(oid)
	if err != nil {
		return "", nil, fmt.Errorf("pkcs11pool: marshal OID: %w", err)
	}

	// Temporary CKA_ID for creation; updated after we compute kid from pubkey.
	tmpID := make([]byte, 16)
	if _, err := rand.Read(tmpID); err != nil {
		return "", nil, fmt.Errorf("pkcs11pool: random: %w", err)
	}

	pubTemplate := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
		pkcs11.NewAttribute(pkcs11.CKA_VERIFY, true),
		pkcs11.NewAttribute(pkcs11.CKA_EC_PARAMS, derOID),
		pkcs11.NewAttribute(pkcs11.CKA_ID, tmpID),
	}
	privTemplate := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
		pkcs11.NewAttribute(pkcs11.CKA_SIGN, true),
		pkcs11.NewAttribute(pkcs11.CKA_SENSITIVE, true),
		pkcs11.NewAttribute(pkcs11.CKA_EXTRACTABLE, false),
		pkcs11.NewAttribute(pkcs11.CKA_DERIVE, true),
		pkcs11.NewAttribute(pkcs11.CKA_ID, tmpID),
	}

	pubHandle, _, err := p.ctx.GenerateKeyPair(
		session,
		[]*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_EC_KEY_PAIR_GEN, nil)},
		pubTemplate,
		privTemplate,
	)
	if err != nil {
		return "", nil, fmt.Errorf("pkcs11pool: generate key pair: %w", err)
	}

	pubBytes, err := p.ReadECPoint(session, pubHandle, curveName)
	if err != nil {
		return "", nil, fmt.Errorf("pkcs11pool: read public key: %w", err)
	}

	// Compute kid from public key hash.
	hash := sha256.Sum256(pubBytes)
	kid := hex.EncodeToString(hash[:16])

	// Update CKA_ID on both handles to the computed kid.
	kidBytes := []byte(kid)
	if err := p.ctx.SetAttributeValue(session, pubHandle, []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_ID, kidBytes),
	}); err != nil {
		return "", nil, fmt.Errorf("pkcs11pool: update pub CKA_ID: %w", err)
	}

	privHandle, err := p.FindPrivateKey(session, KeyByID(tmpID))
	if err != nil {
		return "", nil, fmt.Errorf("pkcs11pool: find priv by tmp ID: %w", err)
	}
	if err := p.ctx.SetAttributeValue(session, privHandle, []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_ID, kidBytes),
	}); err != nil {
		return "", nil, fmt.Errorf("pkcs11pool: update priv CKA_ID: %w", err)
	}

	return kid, pubBytes, nil
}

// --- ECDH ---

// ECDH performs ECDH key agreement using the private key identified by sel
// and the given peer public key (uncompressed or compressed). Returns the raw
// shared secret.
func (p *Pool) ECDH(ctx context.Context, sel KeySelector, peerPubKey []byte) ([]byte, error) {
	session, err := p.Acquire(ctx)
	if err != nil {
		return nil, fmt.Errorf("pkcs11pool: acquire session: %w", err)
	}
	defer p.Release(session)

	privHandle, err := p.FindPrivateKey(session, sel)
	if err != nil {
		return nil, err
	}

	curveName, err := p.GetKeyCurve(session, privHandle)
	if err != nil {
		return nil, err
	}
	curve, err := parseCurve(curveName)
	if err != nil {
		return nil, err
	}

	// Ensure peer key is uncompressed (PKCS#11 requires it).
	ecPoint := peerPubKey
	if len(ecPoint) > 0 && (ecPoint[0] == 0x02 || ecPoint[0] == 0x03) {
		x, y := elliptic.UnmarshalCompressed(curve, ecPoint)
		if x == nil {
			return nil, fmt.Errorf("pkcs11pool: decompress peer key failed")
		}
		ecPoint = elliptic.Marshal(curve, x, y) //nolint:staticcheck
	}

	deriveLen := (curve.Params().BitSize + 7) / 8
	params := pkcs11.NewECDH1DeriveParams(pkcs11.CKD_NULL, nil, ecPoint)

	deriveTemplate := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_SECRET_KEY),
		pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, pkcs11.CKK_GENERIC_SECRET),
		pkcs11.NewAttribute(pkcs11.CKA_EXTRACTABLE, true),
		pkcs11.NewAttribute(pkcs11.CKA_SENSITIVE, false),
		pkcs11.NewAttribute(pkcs11.CKA_VALUE_LEN, deriveLen),
	}

	secretHandle, err := p.ctx.DeriveKey(
		session,
		[]*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_ECDH1_DERIVE, params)},
		privHandle,
		deriveTemplate,
	)
	if err != nil {
		return nil, fmt.Errorf("pkcs11pool: ECDH derive: %w", err)
	}

	attrs, err := p.ctx.GetAttributeValue(session, secretHandle, []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_VALUE, nil),
	})
	if err != nil {
		return nil, fmt.Errorf("pkcs11pool: get derived secret: %w", err)
	}
	if len(attrs) == 0 || len(attrs[0].Value) == 0 {
		return nil, fmt.Errorf("pkcs11pool: empty derived secret")
	}

	// Clean up the derived key object.
	_ = p.ctx.DestroyObject(session, secretHandle)

	return attrs[0].Value, nil
}

// --- Key listing ---

// KeyInfo describes an HSM-managed key.
type KeyInfo struct {
	Kid    string `json:"kid"`
	Curve  string `json:"curve"`
	PubKey []byte `json:"pub_key"` // Compressed EC public key.
}

// ListECKeys returns all EC keys matching the given curves.
// If curves is nil, returns all EC keys.
func (p *Pool) ListECKeys(ctx context.Context, curves []string) ([]KeyInfo, error) {
	session, err := p.Acquire(ctx)
	if err != nil {
		return nil, fmt.Errorf("pkcs11pool: acquire session: %w", err)
	}
	defer p.Release(session)

	template := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PUBLIC_KEY),
		pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, pkcs11.CKK_EC),
	}

	if err := p.ctx.FindObjectsInit(session, template); err != nil {
		return nil, fmt.Errorf("pkcs11pool: find init: %w", err)
	}

	var keys []KeyInfo
	for {
		handles, _, err := p.ctx.FindObjects(session, 32)
		if err != nil {
			_ = p.ctx.FindObjectsFinal(session)
			return nil, fmt.Errorf("pkcs11pool: find objects: %w", err)
		}
		if len(handles) == 0 {
			break
		}

		for _, h := range handles {
			curveName, err := p.GetKeyCurve(session, h)
			if err != nil {
				continue
			}
			if len(curves) > 0 && !containsStr(curves, curveName) {
				continue
			}

			pubBytes, err := p.ReadECPoint(session, h, curveName)
			if err != nil {
				continue
			}

			attrs, err := p.ctx.GetAttributeValue(session, h, []*pkcs11.Attribute{
				pkcs11.NewAttribute(pkcs11.CKA_ID, nil),
			})
			if err != nil || len(attrs) == 0 {
				continue
			}

			keys = append(keys, KeyInfo{
				// CKA_ID is stored as the ASCII hex kid string (see GenerateECKey);
				// convert bytes back to string directly — no hex re-encoding.
				Kid:    string(attrs[0].Value),
				Curve:  curveName,
				PubKey: pubBytes,
			})
		}
	}

	_ = p.ctx.FindObjectsFinal(session)
	return keys, nil
}

// --- Helpers ---

func unwrapECPoint(ecPoint []byte, curve elliptic.Curve) []byte {
	keyLen := (curve.Params().BitSize + 7) / 8
	expectedLen := 1 + 2*keyLen

	// Already a raw uncompressed point.
	if len(ecPoint) == expectedLen && ecPoint[0] == 0x04 {
		return ecPoint
	}

	// Try ASN.1 OCTET STRING unwrap.
	var rawPoint []byte
	rest, err := asn1.Unmarshal(ecPoint, &rawPoint)
	if err == nil && len(rest) == 0 {
		return rawPoint
	}
	return ecPoint
}

// RawSigToASN1 converts a raw ECDSA signature (r||s) to ASN.1 DER when the
// curve is not known. Prefer RawSigToASN1ForCurve, which is exact.
//
// CKM_ECDSA returns r and s zero-padded to the field size, so a conformant
// module always hands back one of a few known lengths. Only a buffer of some
// other length can be the DER that a non-conformant module returns, and it is
// accepted only if it parses as a complete SEQUENCE of two positive INTEGERs.
// The known lengths overlap across curves (a P-224 DER signature can be 64
// bytes, a P-192 one 56), which is why the curve-aware variant exists.
//
// The first byte is deliberately not consulted. r is uniformly random, so a
// raw signature starts with 0x30, the SEQUENCE tag, one time in 256; treating
// that as "already DER" returned an unverifiable signature at that rate.
func RawSigToASN1(raw []byte) ([]byte, error) {
	switch len(raw) {
	case 48, 56, 64, 96, 132:
		// r||s for P-192, P-224, P-256/secp256k1, P-384, P-521.
	default:
		if isDERSignature(raw) {
			return raw, nil
		}
		if len(raw)%2 != 0 {
			return nil, fmt.Errorf("pkcs11pool: invalid raw signature length: %d", len(raw))
		}
	}
	return rawToASN1(raw)
}

// RawSigToASN1ForCurve converts a raw ECDSA signature (r||s) over the given
// curve to ASN.1 DER. A buffer of exactly twice the field size is r||s; any
// other length is accepted only if it is a complete DER signature, for modules
// that return DER against the PKCS#11 specification.
func RawSigToASN1ForCurve(raw []byte, curve elliptic.Curve) ([]byte, error) {
	n := (curve.Params().BitSize + 7) / 8
	if len(raw) == 2*n {
		return rawToASN1(raw)
	}
	if isDERSignature(raw) {
		return raw, nil
	}
	return nil, fmt.Errorf("pkcs11pool: signature is %d bytes; want %d (r||s over %s) or DER", len(raw), 2*n, curve.Params().Name)
}

func rawToASN1(raw []byte) ([]byte, error) {
	half := len(raw) / 2
	r := new(big.Int).SetBytes(raw[:half])
	s := new(big.Int).SetBytes(raw[half:])

	type ecdsaSig struct {
		R, S *big.Int
	}
	return asn1.Marshal(ecdsaSig{R: r, S: s})
}

// isDERSignature reports whether b is exactly one DER SEQUENCE { r, s } with
// both integers positive and nothing trailing.
func isDERSignature(b []byte) bool {
	var sig struct {
		R, S *big.Int
	}
	rest, err := asn1.Unmarshal(b, &sig)
	return err == nil && len(rest) == 0 && sig.R != nil && sig.S != nil && sig.R.Sign() > 0 && sig.S.Sign() > 0
}

func isAlreadyLoggedIn(err error) bool {
	// errors.As, not a type assertion: a wrapped pkcs11.Error would
	// otherwise be missed and a benign "already logged in" reported
	// as a login failure.
	var pe pkcs11.Error
	if errors.As(err, &pe) {
		return pe == pkcs11.CKR_USER_ALREADY_LOGGED_IN
	}
	return false
}

func bytesToUint(b []byte) uint {
	var result uint
	for i := len(b) - 1; i >= 0; i-- {
		result = result<<8 | uint(b[i])
	}
	return result
}

func containsStr(ss []string, s string) bool {
	for _, v := range ss {
		if v == s {
			return true
		}
	}
	return false
}
