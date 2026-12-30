package billing

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/arkfile/Arkfile/database"
	"github.com/arkfile/Arkfile/logging"
	"github.com/arkfile/Arkfile/models"
)

// SweepAllUsers performs the daily settlement: drains every nonzero
// storage_usage_accumulator row into user_credits and writes one 'usage'
// transaction per user. Each user is processed in its own DB transaction,
// so a crash mid-iteration leaves already-settled users correct and the next
// sweep picks up the rest.
//
// The metadata field on each transaction row contains exactly the five fields
// in SettlementMetadata. It deliberately omits any per-day storage time-series
// to preserve privacy.
//
// Returns the aggregate summary. UsersWithNegativeBalance is the point-in-time
// count of users whose balance ended up below zero after this sweep run.
func SweepAllUsers(db *sql.DB, rate *Rate, now time.Time) (SweepSummary, error) {
	if rate == nil {
		return SweepSummary{}, errors.New("billing.SweepAllUsers: nil rate")
	}

	rows, err := db.Query(`
		SELECT username, unbilled_microcents, last_tick_at, last_billed_at
		FROM storage_usage_accumulator
		WHERE unbilled_microcents > 0`)
	if err != nil {
		return SweepSummary{}, fmt.Errorf("billing.SweepAllUsers: list accumulator: %w", err)
	}

	// NOTE: rqlite returns BIGINT columns as JSON float64. Use intermediate
	// float64 scan then cast to int64 (same pattern as billing/meter.go).
	type pending struct {
		username           string
		unbilledMicrocents int64
		lastTickAt         sql.NullString
		lastBilledAt       sql.NullString
	}

	var queue []pending
	for rows.Next() {
		var p pending
		var unbilledF float64
		if scanErr := rows.Scan(&p.username, &unbilledF, &p.lastTickAt, &p.lastBilledAt); scanErr != nil {
			rows.Close()
			return SweepSummary{}, fmt.Errorf("billing.SweepAllUsers: scan: %w", scanErr)
		}
		p.unbilledMicrocents = int64(unbilledF)
		queue = append(queue, p)
	}
	if rerr := rows.Err(); rerr != nil {
		rows.Close()
		return SweepSummary{}, fmt.Errorf("billing.SweepAllUsers: rows: %w", rerr)
	}
	rows.Close()

	summary := SweepSummary{}
	for _, p := range queue {
		if !ShouldMeter(db, p.username) {
			continue
		}
		newBalance, settleErr := settleOneUser(db, rate, now, p.username, p.unbilledMicrocents, p.lastBilledAt)
		if settleErr != nil {
			logging.ErrorLogger.Printf("billing.SweepAllUsers: user settlement failed: %v", settleErr)
			continue
		}
		summary.UsersSettled++
		summary.TotalDrainedMicrocents += p.unbilledMicrocents
		if newBalance < 0 {
			summary.UsersWithNegativeBalance++
		}
	}

	return summary, nil
}

// settleOneUser runs the per-user settlement in a single atomic batch:
//
//  1. Assert storage_usage_accumulator still holds at least drainedMicrocents.
//  2. Subtract drainedMicrocents from user_credits (creating the row if absent).
//  3. Insert one credit_transactions row with type='usage' and the exact post-update balance.
//  4. Subtract drainedMicrocents from storage_usage_accumulator and stamp last_billed_at = now
//     (preserving any concurrent tick that arrived after the candidate scan).
//
// Returns the new balance after settlement.
func settleOneUser(db *sql.DB, rate *Rate, now time.Time, username string, drainedMicrocents int64, lastBilledAt sql.NullString) (int64, error) {
	periodStart, periodEnd, ticksCount := computeSettlementPeriod(lastBilledAt, now)
	metaBytes, err := json.Marshal(SettlementMetadata{
		DrainedMicrocents:           drainedMicrocents,
		RateMicrocentsPerGiBPerHour: rate.MicrocentsPerGiBPerHour,
		PeriodStart:                 periodStart,
		PeriodEnd:                   periodEnd,
		TicksCount:                  ticksCount,
	})
	if err != nil {
		return 0, fmt.Errorf("marshal metadata: %w", err)
	}

	reason := "Daily storage usage"
	stmts := make([]database.Stmt, 0, 6)
	stmts = append(stmts, database.AssertStmts(
		"accumulator_sufficient",
		`EXISTS(SELECT 1 FROM storage_usage_accumulator WHERE username = ? AND unbilled_microcents >= ?)`,
		username, drainedMicrocents,
	)...)
	stmts = append(stmts,
		database.NewStmt(`
			INSERT INTO user_credits (username, balance_usd_microcents, created_at, updated_at)
			VALUES (?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
			ON CONFLICT(username) DO UPDATE SET
				balance_usd_microcents = balance_usd_microcents + excluded.balance_usd_microcents,
				updated_at = CURRENT_TIMESTAMP`,
			username, -drainedMicrocents,
		),
		database.QueryStmt(`
			INSERT INTO credit_transactions
			  (username, amount_usd_microcents, balance_after_usd_microcents,
			   transaction_type, reason, admin_username, metadata, created_at)
			SELECT ?, ?, balance_usd_microcents, ?, ?, NULL, ?, CURRENT_TIMESTAMP
			FROM user_credits
			WHERE username = ?
			RETURNING balance_after_usd_microcents`,
			username, -drainedMicrocents, models.TransactionTypeUsage, reason, string(metaBytes), username,
		),
		database.NewStmt(`
			UPDATE storage_usage_accumulator
			SET unbilled_microcents = unbilled_microcents - ?, last_billed_at = ?
			WHERE username = ?`,
			drainedMicrocents, now.UTC(), username,
		),
	)

	results, err := database.RequestBatch(db, stmts...)
	if err != nil {
		return 0, fmt.Errorf("settle user batch: %w", err)
	}

	returningStep := results[len(results)-2]
	if len(returningStep.Rows) != 1 || len(returningStep.Rows[0]) != 1 {
		return 0, fmt.Errorf("unexpected RETURNING result shape for usage settlement")
	}
	newBalance, err := database.ScanInt64(returningStep.Rows[0][0])
	if err != nil {
		return 0, fmt.Errorf("scan new balance: %w", err)
	}
	return newBalance, nil
}

// computeSettlementPeriod derives the period start/end and the implied tick
// count from the previous last_billed_at watermark. When this is the first
// sweep for the user (no last_billed_at), the period defaults to the last
// 24 hours.
//
// The 'ticks' count is informational only: in normal operation it is 24 (one
// tick per hour over a day); after a skipped sweep day it may be larger.
func computeSettlementPeriod(lastBilledAt sql.NullString, now time.Time) (start time.Time, end time.Time, ticks int) {
	end = now.UTC()
	if !lastBilledAt.Valid || lastBilledAt.String == "" {
		start = end.Add(-24 * time.Hour)
		ticks = 24
		return
	}
	if t, err := time.Parse("2006-01-02 15:04:05", lastBilledAt.String); err == nil {
		start = t.UTC()
	} else if t, err := time.Parse(time.RFC3339, lastBilledAt.String); err == nil {
		start = t.UTC()
	} else {
		// Unparseable: be conservative and use the 24h default rather than
		// guessing or zeroing. Logged at WARN by callers (the scheduler also
		// emits a > 25h skipped-sweep WARN that surfaces this kind of state).
		start = end.Add(-24 * time.Hour)
		ticks = 24
		return
	}
	elapsed := end.Sub(start)
	ticks = int(elapsed.Hours())
	if ticks < 1 {
		ticks = 1
	}
	return
}
