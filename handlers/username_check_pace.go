package handlers

import (
	"sync"
	"time"

	"github.com/labstack/echo/v4"

	"github.com/arkfile/Arkfile/logging"
)

const (
	usernameCheckWindow     = 10 * time.Minute
	usernameCheckFreeChecks = 10
	usernameCheckHalfChecks = 20
	usernameCheckHalfDelay  = 500 * time.Millisecond
	usernameCheckSlowDelay  = time.Second
)

// usernameCheckNow and usernameCheckSleep are replaced in tests.
var (
	usernameCheckNow   = time.Now
	usernameCheckSleep = time.Sleep
)

type usernameCheckTracker struct {
	mu    sync.Mutex
	times []time.Time
}

var (
	usernameCheckMu sync.Mutex
	usernameChecks  = map[string]*usernameCheckTracker{}
)

// usernameCheckDelay is the added wait for the n-th check inside the window.
// The same delay applies whether the username is free or already registered.
func usernameCheckDelay(n int) time.Duration {
	switch {
	case n <= usernameCheckFreeChecks:
		return 0
	case n <= usernameCheckHalfChecks:
		return usernameCheckHalfDelay
	default:
		return usernameCheckSlowDelay
	}
}

func trackerForUsernameChecks(entityID string, now time.Time) *usernameCheckTracker {
	usernameCheckMu.Lock()
	defer usernameCheckMu.Unlock()
	if len(usernameChecks) > 1024 {
		for id, tr := range usernameChecks {
			tr.mu.Lock()
			stale := len(tr.times) == 0 || now.Sub(tr.times[len(tr.times)-1]) > usernameCheckWindow
			tr.mu.Unlock()
			if stale {
				delete(usernameChecks, id)
			}
		}
	}
	tr := usernameChecks[entityID]
	if tr == nil {
		tr = &usernameCheckTracker{}
		usernameChecks[entityID] = tr
	}
	return tr
}

// paceUsernameCheck counts a registration username probe for this address and
// waits when the rolling 10-minute window is past the free allowance. The
// per-address lock is held across the wait so parallel probes cannot finish
// together. Call this only after the username format is valid, and before the
// existence lookup, so the wait does not reveal whether the name is taken.
func paceUsernameCheck(entityID string) {
	if entityID == "" || entityID == "unknown" || entityID == "uninitialized" {
		entityID = "unknown"
	}
	now := usernameCheckNow()
	tr := trackerForUsernameChecks(entityID, now)
	tr.mu.Lock()
	defer tr.mu.Unlock()

	cutoff := now.Add(-usernameCheckWindow)
	kept := tr.times[:0]
	for _, ts := range tr.times {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	n := len(kept) + 1
	tr.times = append(kept, now)
	if delay := usernameCheckDelay(n); delay > 0 {
		usernameCheckSleep(delay)
	}
}

// paceRegistrationUsernameCheck applies the username-check speed bump for the
// anonymous address on this request.
func paceRegistrationUsernameCheck(c echo.Context) {
	paceUsernameCheck(logging.GetOrCreateEntityID(c))
}
