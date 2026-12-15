package auth

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestBackupCodeSlotTimesOutWhenBusy(t *testing.T) {
	for i := 0; i < backupCodeArgonConcurrency; i++ {
		require.NoError(t, acquireBackupCodeSlot())
	}
	t.Cleanup(func() {
		for i := 0; i < backupCodeArgonConcurrency; i++ {
			releaseBackupCodeSlot()
		}
	})

	original := backupCodeArgonWait
	backupCodeArgonWait = 20 * time.Millisecond
	t.Cleanup(func() { backupCodeArgonWait = original })

	err := acquireBackupCodeSlot()
	require.ErrorIs(t, err, ErrBackupCodeVerifierBusy)
}
