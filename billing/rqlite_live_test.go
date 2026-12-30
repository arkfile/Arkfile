package billing

import (
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/arkfile/Arkfile/database"
	"github.com/arkfile/Arkfile/models"
)

// TestLiveRqliteBillingAtomicity verifies real billing batch transactions
// (rollback on duplicate transaction_id, concurrent credits without lost
// updates, and single-winner invoice settlement) against a running rqlited
// instance when ARKFILE_LIVE_RQLITE_TEST=1 is set.
// online-integrity-test.sh runs this test automatically under fdre2e.sh.
func TestLiveRqliteBillingAtomicity(t *testing.T) {
	if os.Getenv("ARKFILE_LIVE_RQLITE_TEST") != "1" {
		t.Skip("set ARKFILE_LIVE_RQLITE_TEST=1 with RQLITE_USERNAME and RQLITE_PASSWORD to run live rqlite billing tests")
	}

	db, err := database.OpenMaintenanceDB()
	if err != nil {
		t.Fatalf("OpenMaintenanceDB: %v", err)
	}
	defer db.Close()

	username := fmt.Sprintf("tx-billing-%d", time.Now().UnixNano())
	if _, err := db.Exec(
		`INSERT INTO users (username, username_folded, account_kdf_salt, account_kdf_profile, storage_limit_bytes, is_admin, is_approved)
		 VALUES (?, ?, 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=', 1, 1073741824, 0, 1)`,
		username, username,
	); err != nil {
		t.Fatalf("seed temporary live rqlite test user: %v", err)
	}
	t.Cleanup(func() {
		_, _ = database.ExecBatch(db,
			database.NewStmt(`DELETE FROM payment_invoices WHERE username = ?`, username),
			database.NewStmt(`DELETE FROM credit_transactions WHERE username = ?`, username),
			database.NewStmt(`DELETE FROM storage_usage_accumulator WHERE username = ?`, username),
			database.NewStmt(`DELETE FROM user_credits WHERE username = ?`, username),
			database.NewStmt(`DELETE FROM users WHERE username = ?`, username),
		)
	})

	// 1. Duplicate providerTxID must roll back user_credits on live rqlite.
	dupTxID := fmt.Sprintf("live-dup-%d", time.Now().UnixNano())
	if _, err := ProcessPayment(db, username, 1_000_000, dupTxID, "bitcart"); err != nil {
		t.Fatalf("initial ProcessPayment failed: %v", err)
	}
	if _, err := ProcessPayment(db, username, 1_000_000, dupTxID, "bitcart"); err == nil {
		t.Fatal("expected duplicate providerTxID error on live rqlite, got nil")
	}
	var balF float64
	if err := db.QueryRow(`SELECT balance_usd_microcents FROM user_credits WHERE username = ?`, username).Scan(&balF); err != nil {
		t.Fatalf("read balance after duplicate rollback: %v", err)
	}
	if int64(balF) != 1_000_000 {
		t.Fatalf("balance after duplicate providerTxID = %d, want 1000000 (rollback failed on live rqlite)", int64(balF))
	}

	// 2. Concurrent ProcessPayment + GiftCredits must not lose any microcent.
	const payWorkers = 5
	const giftWorkers = 5
	const delta int64 = 100_000
	var wg sync.WaitGroup
	errCh := make(chan error, payWorkers+giftWorkers)
	for i := 0; i < payWorkers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			txID := fmt.Sprintf("live-pay-%s-%d", username, idx)
			if _, pErr := ProcessPayment(db, username, delta, txID, "bitcart"); pErr != nil {
				errCh <- pErr
			}
		}(i)
	}
	for i := 0; i < giftWorkers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if _, gErr := GiftCredits(db, username, delta, fmt.Sprintf("live gift %d", idx), "arkfile-dev-admin"); gErr != nil {
				errCh <- gErr
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for opErr := range errCh {
		t.Fatalf("concurrent live rqlite billing op failed: %v", opErr)
	}

	if err := db.QueryRow(`SELECT balance_usd_microcents FROM user_credits WHERE username = ?`, username).Scan(&balF); err != nil {
		t.Fatalf("read balance after concurrent ops: %v", err)
	}
	wantAfterConcurrent := int64(1_000_000) + int64(payWorkers+giftWorkers)*delta
	if int64(balF) != wantAfterConcurrent {
		t.Fatalf("balance after concurrent live rqlite credits = %d, want %d", int64(balF), wantAfterConcurrent)
	}

	// 3. Concurrent SettlePaymentInvoice must credit exactly once on live rqlite.
	inv := &models.PaymentInvoice{
		InvoiceID:           fmt.Sprintf("live-inv-%d", time.Now().UnixNano()),
		Username:            username,
		AmountUSDMicrocents: 2_000_000,
		Status:              models.PaymentStatusPending,
		Provider:            "bitcart",
		ProviderInvoiceID:   fmt.Sprintf("live-prov-inv-%d", time.Now().UnixNano()),
	}
	if _, err := db.Exec(
		`INSERT INTO payment_invoices (invoice_id, username, amount_usd_microcents, status, provider, provider_invoice_id)
		 VALUES (?, ?, ?, ?, ?, ?)`,
		inv.InvoiceID, inv.Username, inv.AmountUSDMicrocents, inv.Status, inv.Provider, inv.ProviderInvoiceID,
	); err != nil {
		t.Fatalf("seed live invoice: %v", err)
	}

	const settleWorkers = 6
	var settleWG sync.WaitGroup
	settleErrs := make(chan error, settleWorkers)
	for i := 0; i < settleWorkers; i++ {
		settleWG.Add(1)
		go func() {
			defer settleWG.Done()
			copyInv := *inv
			if _, sErr := SettlePaymentInvoice(db, &copyInv, "bitcart"); sErr != nil {
				settleErrs <- sErr
			}
		}()
	}
	settleWG.Wait()
	close(settleErrs)
	for sErr := range settleErrs {
		t.Fatalf("concurrent live SettlePaymentInvoice error: %v", sErr)
	}

	if err := db.QueryRow(`SELECT balance_usd_microcents FROM user_credits WHERE username = ?`, username).Scan(&balF); err != nil {
		t.Fatalf("read final balance: %v", err)
	}
	wantFinal := wantAfterConcurrent + inv.AmountUSDMicrocents
	if int64(balF) != wantFinal {
		t.Fatalf("final balance after concurrent invoice settle = %d, want %d", int64(balF), wantFinal)
	}
}
