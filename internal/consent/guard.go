package consent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strconv"
	"time"

	"github.com/aditya9277/amipatched/internal/store"
)

// Why these guards exist (threat model B3, "approval fatigue"):
//
// An agent that can't approve a change itself might try the next best thing:
// asking again and again until a tired human clicks the wrong button. Two
// rules make that useless:
//
//   - Only one approval request can be open at a time (the "busy" lock), so
//     an agent can't stack ten dialogs on top of each other.
//   - After 2 declines within 10 minutes, every request is refused for the
//     next 10 minutes without showing anything. "No" means no.

// Store meta keys owned by this package.
const (
	metaPending    = "consent.pending"        // "<expiry unix>:<random token>" while a request is open
	metaCooldown   = "consent.cooldown_until" // unix time until which requests are refused
	metaConfigHash = "consent.config_hash"    // hash of the human-approved sensitive settings
)

// Rate-limit and lock parameters.
const (
	declineWindow = 10 * time.Minute // look-back window for counting declines
	declineLimit  = 2                // this many declines in the window triggers the cooldown
	cooldownFor   = 10 * time.Minute // how long requests are refused after that
	pendingGrace  = 30 * time.Second // the lock outlives the dialog timeout by this much
)

// Outcomes recorded with store.RecordConsent.
const (
	outcomeRequested   = "requested"
	outcomeApproved    = "approved"
	outcomeDeclined    = "declined"
	outcomeTimedOut    = "timed_out"
	outcomeRateLimited = "rate_limited"
	outcomeCancelled   = "cancelled" // the caller's context was cancelled (e.g. Ctrl-C)
)

// checkRateLimit refuses a request when the human recently said no twice.
// Errors reading the store also refuse: when in doubt, ask less, not more.
func checkRateLimit(ctx context.Context, st *store.Store, at time.Time) error {
	declines, err := st.ConsentOutcomesSince(ctx, at.Add(-declineWindow), outcomeDeclined)
	if err != nil {
		return fmt.Errorf("checking recent approval requests: %w", err)
	}
	if declines >= declineLimit {
		return ErrRateLimited
	}
	until, err := st.GetMeta(ctx, metaCooldown)
	if err != nil {
		return fmt.Errorf("checking recent approval requests: %w", err)
	}
	if n, err := strconv.ParseInt(until, 10, 64); err == nil && at.Unix() < n {
		return ErrRateLimited
	}
	return nil
}

// noteDecline starts the 10-minute cooldown once the decline limit is reached.
// The count alone would let the refusal end early (e.g. declines at minute 0
// and minute 9 would only block until minute 10); the stored deadline makes
// the refusal last the full 10 minutes after the second decline.
func noteDecline(ctx context.Context, st *store.Store, at time.Time) {
	declines, err := st.ConsentOutcomesSince(ctx, at.Add(-declineWindow), outcomeDeclined)
	if err != nil || declines < declineLimit {
		return
	}
	_ = st.SetMeta(ctx, metaCooldown, strconv.FormatInt(at.Add(cooldownFor).Unix(), 10))
}

// acquirePending takes the "one open request at a time" lock. It returns
// ErrBusy when another request (from this or another amipatched process) is
// still open. The lock expires on its own after timeout+30s, so a crashed
// process can't block approvals forever.
//
// The check and the write must be one atomic step: two processes reading
// "free" at the same moment would both show a dialog. GetMeta followed by
// SetMeta can't guarantee that, so this uses a single SQLite upsert on the
// meta table that only overwrites an expired marker.
func acquirePending(ctx context.Context, st *store.Store, at time.Time, timeout time.Duration) (release func(), err error) {
	expiry := at.Add(timeout + pendingGrace).Unix()
	token := strconv.FormatInt(expiry, 10) + ":" + randomHex(8)
	res, err := st.DB().ExecContext(ctx,
		`INSERT INTO meta (k, v) VALUES (?, ?)
		 ON CONFLICT(k) DO UPDATE SET v = excluded.v WHERE CAST(meta.v AS INTEGER) <= ?`,
		metaPending, token, at.Unix())
	if err != nil {
		return nil, fmt.Errorf("opening approval request: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return nil, ErrBusy
	}
	release = func() {
		// Clear only our own marker. Use a fresh context: the caller's may
		// already be cancelled, and the lock must be released anyway.
		_, _ = st.DB().ExecContext(context.Background(),
			`UPDATE meta SET v = '0' WHERE k = ? AND v = ?`, metaPending, token)
	}
	return release, nil
}

// randomHex returns n random bytes as hex. It is only used to tell lock
// owners apart, so a failure of the random source just yields a fixed token.
func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "0"
	}
	return hex.EncodeToString(b)
}
