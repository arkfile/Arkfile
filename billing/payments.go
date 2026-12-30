package billing

import (
	"database/sql"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/arkfile/Arkfile/database"
	"github.com/arkfile/Arkfile/models"
)

// ProcessPayment credits a user's balance for a provider-settled top-up in a
// single atomic batch transaction. The provider invoice ID is stored as
// credit_transactions.transaction_id for idempotency.
func ProcessPayment(db *sql.DB, username string, amountMicrocents int64, providerTxID string, paymentType string) (*models.CreditTransaction, error) {
	if err := validatePaymentInput(username, amountMicrocents, providerTxID); err != nil {
		return nil, err
	}

	reason := fmt.Sprintf("Payment top-up via %s", paymentType)
	stmts := buildPaymentCreditStmts(username, amountMicrocents, providerTxID, reason)

	results, err := database.RequestBatch(db, stmts...)
	if err != nil {
		if database.IsConstraintFailure(err, "balance_no_overflow") {
			return nil, errors.New("billing.ProcessPayment: balance overflow")
		}
		if isUniqueConstraintError(err) {
			return nil, fmt.Errorf("billing.ProcessPayment: insert transaction (likely duplicate transaction_id): %w", err)
		}
		return nil, fmt.Errorf("billing.ProcessPayment: %w", err)
	}

	id, newBalance, err := extractCreditTxReturning(results[len(results)-1])
	if err != nil {
		return nil, fmt.Errorf("billing.ProcessPayment: %w", err)
	}

	return &models.CreditTransaction{
		ID:                        id,
		TransactionID:             &providerTxID,
		Username:                  username,
		AmountUSDMicrocents:       amountMicrocents,
		BalanceAfterUSDMicrocents: newBalance,
		TransactionType:           models.TransactionTypePayment,
		Reason:                    &reason,
		CreatedAt:                 time.Now().UTC(),
	}, nil
}

func validatePaymentInput(username string, amountMicrocents int64, providerTxID string) error {
	if username == "" {
		return errors.New("billing.ProcessPayment: empty target username")
	}
	if amountMicrocents <= 0 {
		return errors.New("billing.ProcessPayment: amount must be positive microcents")
	}
	if providerTxID == "" {
		return errors.New("billing.ProcessPayment: provider transaction ID is required")
	}
	return nil
}

// buildPaymentCreditStmts produces the atomic statements that verify no int64
// overflow, upsert user_credits using relative SQL addition, and insert the
// credit_transactions row returning (id, balance_after_usd_microcents).
func buildPaymentCreditStmts(username string, amountMicrocents int64, providerTxID string, reason string) []database.Stmt {
	stmts := make([]database.Stmt, 0, 5)
	stmts = append(stmts, database.AssertStmts(
		"balance_no_overflow",
		`NOT EXISTS(SELECT 1 FROM user_credits WHERE username = ? AND balance_usd_microcents > ?)`,
		username, math.MaxInt64-amountMicrocents,
	)...)
	stmts = append(stmts,
		database.NewStmt(`
			INSERT INTO user_credits (username, balance_usd_microcents, created_at, updated_at)
			VALUES (?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
			ON CONFLICT(username) DO UPDATE SET
				balance_usd_microcents = balance_usd_microcents + excluded.balance_usd_microcents,
				updated_at = CURRENT_TIMESTAMP`,
			username, amountMicrocents,
		),
		database.QueryStmt(`
			INSERT INTO credit_transactions
			  (transaction_id, username, amount_usd_microcents, balance_after_usd_microcents,
			   transaction_type, reason, created_at)
			SELECT ?, ?, ?, balance_usd_microcents, ?, ?, CURRENT_TIMESTAMP
			FROM user_credits
			WHERE username = ?
			RETURNING id, balance_after_usd_microcents`,
			providerTxID, username, amountMicrocents, models.TransactionTypePayment, reason, username,
		),
	)
	return stmts
}

func extractCreditTxReturning(step database.RequestStepResult) (int64, int64, error) {
	if len(step.Rows) != 1 || len(step.Rows[0]) != 2 {
		return 0, 0, fmt.Errorf("unexpected RETURNING result shape for credit_transactions")
	}
	id, err := database.ScanInt64(step.Rows[0][0])
	if err != nil {
		return 0, 0, err
	}
	balanceAfter, err := database.ScanInt64(step.Rows[0][1])
	if err != nil {
		return 0, 0, err
	}
	return id, balanceAfter, nil
}

// settleableStatuses lists local statuses that may move to paid when the
// provider reports the invoice complete. expired and failed are included
// because a provider operator can complete an invoice after a late payment.
var settleableStatuses = []string{
	models.PaymentStatusPending,
	models.PaymentStatusConfirming,
	models.PaymentStatusExpired,
	models.PaymentStatusFailed,
}

func isSettleableStatus(status string) bool {
	for _, s := range settleableStatuses {
		if s == status {
			return true
		}
	}
	return false
}

// SettlePaymentInvoice credits the user and marks the local invoice paid in one
// atomic batch transaction. If the invoice is already paid but lacks a matching
// credit row, only the credit is applied. Callers must only invoke it after the
// provider reports the invoice paid.
func SettlePaymentInvoice(db *sql.DB, invoice *models.PaymentInvoice, paymentType string) (*models.CreditTransaction, error) {
	if invoice == nil {
		return nil, errors.New("billing.SettlePaymentInvoice: nil invoice")
	}
	if invoice.ProviderInvoiceID == "" {
		return nil, errors.New("billing.SettlePaymentInvoice: missing provider invoice ID")
	}

	hasCredit, err := models.CreditTransactionExistsForProviderID(db, invoice.ProviderInvoiceID)
	if err != nil {
		return nil, fmt.Errorf("billing.SettlePaymentInvoice: check existing credit: %w", err)
	}
	if hasCredit {
		if invoice.Status != "paid" {
			if err := models.UpdatePaymentInvoiceStatus(db, invoice.InvoiceID, "paid"); err != nil {
				return nil, fmt.Errorf("billing.SettlePaymentInvoice: mark paid: %w", err)
			}
		}
		return nil, nil
	}

	if invoice.Status == "paid" {
		return ProcessPayment(db, invoice.Username, invoice.AmountUSDMicrocents, invoice.ProviderInvoiceID, paymentType)
	}
	if !isSettleableStatus(invoice.Status) {
		return nil, fmt.Errorf("billing.SettlePaymentInvoice: cannot settle invoice in status %s", invoice.Status)
	}
	if err := validatePaymentInput(invoice.Username, invoice.AmountUSDMicrocents, invoice.ProviderInvoiceID); err != nil {
		return nil, err
	}

	reason := fmt.Sprintf("Payment top-up via %s", paymentType)
	stmts := make([]database.Stmt, 0, 9)
	stmts = append(stmts, database.AssertStmts(
		"invoice_settleable",
		`EXISTS(SELECT 1 FROM payment_invoices WHERE invoice_id = ? AND status IN (?, ?, ?, ?))`,
		invoice.InvoiceID, settleableStatuses[0], settleableStatuses[1], settleableStatuses[2], settleableStatuses[3],
	)...)
	creditStmts := buildPaymentCreditStmts(invoice.Username, invoice.AmountUSDMicrocents, invoice.ProviderInvoiceID, reason)
	stmts = append(stmts, creditStmts...)
	creditReturningIdx := len(stmts) - 1
	stmts = append(stmts, database.NewStmt(
		`UPDATE payment_invoices
		 SET status = ?, updated_at = CURRENT_TIMESTAMP
		 WHERE invoice_id = ? AND status IN (?, ?, ?, ?)`,
		models.PaymentStatusPaid, invoice.InvoiceID,
		settleableStatuses[0], settleableStatuses[1], settleableStatuses[2], settleableStatuses[3],
	))

	results, err := database.RequestBatch(db, stmts...)
	if err != nil {
		if database.IsConstraintFailure(err, "invoice_settleable") {
			latest, getErr := models.GetPaymentInvoice(db, invoice.InvoiceID)
			if getErr == nil && latest.Status == "paid" {
				exists, checkErr := models.CreditTransactionExistsForProviderID(db, invoice.ProviderInvoiceID)
				if checkErr == nil && exists {
					return nil, nil
				}
			}
			return nil, fmt.Errorf("billing.SettlePaymentInvoice: invoice %s is no longer settleable", invoice.InvoiceID)
		}
		if database.IsConstraintFailure(err, "balance_no_overflow") {
			return nil, errors.New("billing.ProcessPayment: balance overflow")
		}
		if isUniqueConstraintError(err) {
			// Another worker already recorded the credit row; ensure the local
			// invoice status advances to paid without double-crediting.
			exists, chkErr := models.CreditTransactionExistsForProviderID(db, invoice.ProviderInvoiceID)
			if chkErr != nil {
				return nil, chkErr
			}
			if exists {
				marked, markErr := models.AdvancePaymentInvoiceStatus(db, invoice.InvoiceID, settleableStatuses, models.PaymentStatusPaid)
				if markErr != nil {
					return nil, fmt.Errorf("billing.SettlePaymentInvoice: update invoice status: %w", markErr)
				}
				if marked {
					return nil, nil
				}
				latest, getErr := models.GetPaymentInvoice(db, invoice.InvoiceID)
				if getErr == nil && latest.Status == "paid" {
					return nil, nil
				}
				return nil, fmt.Errorf("billing.SettlePaymentInvoice: invoice %s is no longer settleable", invoice.InvoiceID)
			}
			return nil, fmt.Errorf("billing.ProcessPayment: insert transaction (likely duplicate transaction_id): %w", err)
		}
		return nil, fmt.Errorf("billing.SettlePaymentInvoice: %w", err)
	}

	id, newBalance, err := extractCreditTxReturning(results[creditReturningIdx])
	if err != nil {
		return nil, fmt.Errorf("billing.SettlePaymentInvoice: %w", err)
	}

	return &models.CreditTransaction{
		ID:                        id,
		TransactionID:             &invoice.ProviderInvoiceID,
		Username:                  invoice.Username,
		AmountUSDMicrocents:       invoice.AmountUSDMicrocents,
		BalanceAfterUSDMicrocents: newBalance,
		TransactionType:           models.TransactionTypePayment,
		Reason:                    &reason,
		CreatedAt:                 time.Now().UTC(),
	}, nil
}

func isDuplicateTransactionIDError(err error) bool {
	return err != nil && strings.Contains(err.Error(), "duplicate transaction_id")
}
