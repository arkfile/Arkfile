package handlers

import (
	"database/sql"
	"fmt"
	"time"

	"github.com/arkfile/Arkfile/database"
)

const shareDownloadLeaseTTL = 24 * time.Hour

const shareDownloadLeaseTimeFormat = "2006-01-02 15:04:05"

// shareDownloadLimitReached reports whether a share has used every configured
// download slot. A null max is unlimited.
func shareDownloadLimitReached(accessCount int64, maxAccesses sql.NullFloat64) bool {
	return maxAccesses.Valid && accessCount >= int64(maxAccesses.Float64)
}

// shareDownloadLimitBlocks reports whether this caller must be refused because
// the share is exhausted and they do not hold a live download lease. Callers
// under the cap are allowed without a lease lookup.
func shareDownloadLimitBlocks(shareID, entityID string, accessCount int64, maxAccesses sql.NullFloat64) (bool, error) {
	if !shareDownloadLimitReached(accessCount, maxAccesses) {
		return false, nil
	}
	active, err := shareDownloadLeaseActive(shareID, entityID, time.Now())
	if err != nil {
		return true, err
	}
	return !active, nil
}

func shareDownloadLeaseActive(shareID, entityID string, now time.Time) (bool, error) {
	if shareID == "" || entityID == "" {
		return false, nil
	}
	var expires time.Time
	err := database.DB.QueryRow(
		`SELECT expires_at FROM share_download_leases WHERE share_id = ? AND entity_id = ?`,
		shareID, entityID,
	).Scan(&expires)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("share download lease: %w", err)
	}
	return now.Before(expires), nil
}

// grantShareDownloadLease records that this address consumed a download slot
// and may refresh its chunk ticket until the last chunk is delivered or the
// lease expires. A completed download does not keep the lease, so the next
// visit is a new download and counts against max_accesses.
func grantShareDownloadLease(shareID, entityID string, now time.Time) error {
	if shareID == "" || entityID == "" {
		return nil
	}
	expires := now.UTC().Add(shareDownloadLeaseTTL).Format(shareDownloadLeaseTimeFormat)
	created := now.UTC().Format(shareDownloadLeaseTimeFormat)
	_, err := database.DB.Exec(`
		INSERT INTO share_download_leases (share_id, entity_id, expires_at, created_at)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(share_id, entity_id) DO UPDATE SET expires_at = excluded.expires_at
	`, shareID, entityID, expires, created)
	if err != nil {
		return fmt.Errorf("share download lease: grant: %w", err)
	}
	return nil
}

// clearShareDownloadLease ends the in-progress download for this address.
// Call it after the last chunk has been delivered.
func clearShareDownloadLease(shareID, entityID string) error {
	if shareID == "" || entityID == "" {
		return nil
	}
	_, err := database.DB.Exec(
		`DELETE FROM share_download_leases WHERE share_id = ? AND entity_id = ?`,
		shareID, entityID,
	)
	if err != nil {
		return fmt.Errorf("share download lease: clear: %w", err)
	}
	return nil
}
