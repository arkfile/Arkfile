package billing

import (
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/arkfile/Arkfile/database"
	"github.com/arkfile/Arkfile/models"
)

// GiftCredits adds admin-gifted storage credits to a user's balance in a single
// atomic batch transaction.
//
// Validation rules:
//   - amountUSDMicrocents MUST be strictly positive (negative gifts are rejected;
//     admin adjustments that deduct balance are a separate explicit feature).
//   - reason MUST be non-empty (recorded in the ledger for audit).
//   - adminUsername MUST be non-empty (recorded in the ledger).
//   - username MUST be non-empty.
//
// Creates the user_credits row if it does not yet exist.
func GiftCredits(db *sql.DB, username string, amountUSDMicrocents int64, reason, adminUsername string) (*models.CreditTransaction, error) {
	if username == "" {
		return nil, errors.New("billing.GiftCredits: empty target username")
	}
	if amountUSDMicrocents <= 0 {
		return nil, errors.New("billing.GiftCredits: amount must be positive microcents")
	}
	if reason == "" {
		return nil, errors.New("billing.GiftCredits: reason is required")
	}
	if adminUsername == "" {
		return nil, errors.New("billing.GiftCredits: admin username is required")
	}

	results, err := database.RequestBatch(db,
		database.NewStmt(`
			INSERT INTO user_credits (username, balance_usd_microcents, created_at, updated_at)
			VALUES (?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
			ON CONFLICT(username) DO UPDATE SET
				balance_usd_microcents = balance_usd_microcents + excluded.balance_usd_microcents,
				updated_at = CURRENT_TIMESTAMP`,
			username, amountUSDMicrocents,
		),
		database.QueryStmt(`
			INSERT INTO credit_transactions
			  (username, amount_usd_microcents, balance_after_usd_microcents,
			   transaction_type, reason, admin_username, created_at)
			SELECT ?, ?, balance_usd_microcents, ?, ?, ?, CURRENT_TIMESTAMP
			FROM user_credits
			WHERE username = ?
			RETURNING id, balance_after_usd_microcents`,
			username, amountUSDMicrocents, models.TransactionTypeGift, reason, adminUsername, username,
		),
	)
	if err != nil {
		return nil, fmt.Errorf("billing.GiftCredits: %w", err)
	}

	id, newBalance, err := extractCreditTxReturning(results[1])
	if err != nil {
		return nil, fmt.Errorf("billing.GiftCredits: %w", err)
	}

	reasonCopy := reason
	adminCopy := adminUsername
	return &models.CreditTransaction{
		ID:                        id,
		Username:                  username,
		AmountUSDMicrocents:       amountUSDMicrocents,
		BalanceAfterUSDMicrocents: newBalance,
		TransactionType:           models.TransactionTypeGift,
		Reason:                    &reasonCopy,
		AdminUsername:             &adminCopy,
		CreatedAt:                 time.Now().UTC(),
	}, nil
}
