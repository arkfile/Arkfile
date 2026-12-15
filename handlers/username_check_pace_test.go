package handlers

import (
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUsernameCheckDelayBands(t *testing.T) {
	assert.Equal(t, time.Duration(0), usernameCheckDelay(1))
	assert.Equal(t, time.Duration(0), usernameCheckDelay(10))
	assert.Equal(t, 500*time.Millisecond, usernameCheckDelay(11))
	assert.Equal(t, 500*time.Millisecond, usernameCheckDelay(20))
	assert.Equal(t, time.Second, usernameCheckDelay(21))
	assert.Equal(t, time.Second, usernameCheckDelay(100))
}

func TestPaceUsernameCheckQueuesAndAgesOut(t *testing.T) {
	usernameCheckMu.Lock()
	usernameChecks = map[string]*usernameCheckTracker{}
	usernameCheckMu.Unlock()
	t.Cleanup(func() {
		usernameCheckMu.Lock()
		usernameChecks = map[string]*usernameCheckTracker{}
		usernameCheckMu.Unlock()
	})

	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	var sleeps []time.Duration
	usernameCheckNow = func() time.Time { return now }
	usernameCheckSleep = func(d time.Duration) {
		mu.Lock()
		sleeps = append(sleeps, d)
		mu.Unlock()
	}
	t.Cleanup(func() {
		usernameCheckNow = time.Now
		usernameCheckSleep = time.Sleep
	})

	for i := 0; i < 10; i++ {
		paceUsernameCheck("entity-a")
	}
	require.Empty(t, sleeps)

	paceUsernameCheck("entity-a")
	paceUsernameCheck("entity-b")
	require.Equal(t, []time.Duration{500 * time.Millisecond}, sleeps)

	now = now.Add(usernameCheckWindow + time.Second)
	paceUsernameCheck("entity-a")
	require.Len(t, sleeps, 1)
}

func TestPaceUsernameCheckSerializesOneAddress(t *testing.T) {
	usernameCheckMu.Lock()
	usernameChecks = map[string]*usernameCheckTracker{}
	usernameCheckMu.Unlock()

	var current int
	var maxConcurrent int
	var mu sync.Mutex
	usernameCheckNow = time.Now
	usernameCheckSleep = func(time.Duration) {
		mu.Lock()
		current++
		if current > maxConcurrent {
			maxConcurrent = current
		}
		held := current
		mu.Unlock()
		time.Sleep(20 * time.Millisecond)
		mu.Lock()
		current--
		mu.Unlock()
		if held > 1 {
			t.Errorf("overlapping waits for one address: %d", held)
		}
	}
	t.Cleanup(func() {
		usernameCheckNow = time.Now
		usernameCheckSleep = time.Sleep
		usernameCheckMu.Lock()
		usernameChecks = map[string]*usernameCheckTracker{}
		usernameCheckMu.Unlock()
	})

	// Fill the free band so the next checks take the lock across the wait.
	for i := 0; i < usernameCheckFreeChecks; i++ {
		paceUsernameCheck("entity-serial")
	}
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			paceUsernameCheck("entity-serial")
		}()
	}
	wg.Wait()
	assert.Equal(t, 1, maxConcurrent)
}
