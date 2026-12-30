package billing

import (
	"database/sql"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/arkfile/Arkfile/models"
	_ "github.com/mattn/go-sqlite3"
)

func openConcurrentBillingTestDB(t *testing.T) *sql.DB {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "billing-concurrent.sqlite")
	db, err := sql.Open("sqlite3", fmt.Sprintf("file:%s?_busy_timeout=10000&_journal_mode=WAL&_foreign_keys=on&_txlock=immediate", dbPath))
	if err != nil {
		t.Fatalf("open sqlite3: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	schema := `
		CREATE TABLE users (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			username TEXT UNIQUE NOT NULL
		);
		CREATE TABLE user_credits (
			username TEXT PRIMARY KEY,
			balance_usd_microcents BIGINT NOT NULL DEFAULT 0,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			FOREIGN KEY (username) REFERENCES users(username) ON DELETE CASCADE
		);
		CREATE TABLE credit_transactions (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			transaction_id TEXT UNIQUE DEFAULT NULL,
			username TEXT NOT NULL,
			amount_usd_microcents BIGINT NOT NULL,
			balance_after_usd_microcents BIGINT NOT NULL,
			transaction_type TEXT NOT NULL,
			reason TEXT,
			admin_username TEXT,
			metadata TEXT,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			FOREIGN KEY (username) REFERENCES users(username) ON DELETE CASCADE
		);
		CREATE TABLE payment_invoices (
			invoice_id TEXT PRIMARY KEY,
			username TEXT NOT NULL,
			amount_usd_microcents BIGINT NOT NULL,
			status TEXT NOT NULL DEFAULT 'pending',
			provider TEXT NOT NULL DEFAULT 'bitcart',
			provider_invoice_id TEXT,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			FOREIGN KEY (username) REFERENCES users(username) ON DELETE CASCADE
		);
		CREATE TABLE storage_usage_accumulator (
			username TEXT PRIMARY KEY,
			unbilled_microcents BIGINT NOT NULL DEFAULT 0,
			last_tick_at TIMESTAMP,
			last_billed_at TIMESTAMP,
			FOREIGN KEY (username) REFERENCES users(username) ON DELETE CASCADE
		);
		INSERT INTO users (username) VALUES ('alice');
	`
	if _, err := db.Exec(schema); err != nil {
		t.Fatalf("init schema: %v", err)
	}
	return db
}

func TestProcessPayment_ConcurrentCreditsNoLostUpdates(t *testing.T) {
	db := openConcurrentBillingTestDB(t)

	const workers = 10
	const eachMicrocents int64 = 250_000
	var wg sync.WaitGroup
	errCh := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, err := ProcessPayment(db, "alice", eachMicrocents, fmt.Sprintf("prov-concurrent-%d", idx), "bitcart")
			if err != nil {
				errCh <- err
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent ProcessPayment failed: %v", err)
	}

	var balance int64
	if err := db.QueryRow(`SELECT balance_usd_microcents FROM user_credits WHERE username = 'alice'`).Scan(&balance); err != nil {
		t.Fatal(err)
	}
	want := int64(workers) * eachMicrocents
	if balance != want {
		t.Fatalf("balance after %d concurrent credits = %d, want %d (lost update)", workers, balance, want)
	}

	var txCount int
	if err := db.QueryRow(`SELECT COUNT(*) FROM credit_transactions WHERE username = 'alice'`).Scan(&txCount); err != nil {
		t.Fatal(err)
	}
	if txCount != workers {
		t.Fatalf("credit_transactions count = %d, want %d", txCount, workers)
	}
}

func TestGiftCredits_ConcurrentNoLostUpdates(t *testing.T) {
	db := openConcurrentBillingTestDB(t)

	const workers = 8
	const eachMicrocents int64 = 100_000
	var wg sync.WaitGroup
	errCh := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, err := GiftCredits(db, "alice", eachMicrocents, fmt.Sprintf("gift %d", idx), "admin")
			if err != nil {
				errCh <- err
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent GiftCredits failed: %v", err)
	}

	var balance int64
	if err := db.QueryRow(`SELECT balance_usd_microcents FROM user_credits WHERE username = 'alice'`).Scan(&balance); err != nil {
		t.Fatal(err)
	}
	want := int64(workers) * eachMicrocents
	if balance != want {
		t.Fatalf("balance after %d concurrent gifts = %d, want %d (lost update)", workers, balance, want)
	}
}

func TestSettlePaymentInvoice_ConcurrentSingleWinner(t *testing.T) {
	db := openConcurrentBillingTestDB(t)

	inv := &models.PaymentInvoice{
		InvoiceID:           "inv-race-1",
		Username:            "alice",
		AmountUSDMicrocents: 5_000_000,
		Status:              models.PaymentStatusPending,
		Provider:            "bitcart",
		ProviderInvoiceID:   "bitcart-race-1",
	}
	if _, err := db.Exec(
		`INSERT INTO payment_invoices (invoice_id, username, amount_usd_microcents, status, provider, provider_invoice_id)
		 VALUES (?, ?, ?, ?, ?, ?)`,
		inv.InvoiceID, inv.Username, inv.AmountUSDMicrocents, inv.Status, inv.Provider, inv.ProviderInvoiceID,
	); err != nil {
		t.Fatal(err)
	}

	const workers = 8
	var wg sync.WaitGroup
	var mu sync.Mutex
	creditedCount := 0
	errCh := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			copyInv := *inv
			tx, err := SettlePaymentInvoice(db, &copyInv, "bitcart")
			if err != nil {
				errCh <- err
				return
			}
			if tx != nil {
				mu.Lock()
				creditedCount++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent SettlePaymentInvoice returned unexpected error: %v", err)
	}
	if creditedCount != 1 {
		t.Fatalf("expected exactly 1 winning credit, got %d", creditedCount)
	}

	var balance int64
	if err := db.QueryRow(`SELECT balance_usd_microcents FROM user_credits WHERE username = 'alice'`).Scan(&balance); err != nil {
		t.Fatal(err)
	}
	if balance != inv.AmountUSDMicrocents {
		t.Fatalf("balance = %d, want %d (double credit)", balance, inv.AmountUSDMicrocents)
	}
}

func TestSettleOneUser_PreservesConcurrentTickAndBlocksDoubleDrain(t *testing.T) {
	db := openConcurrentBillingTestDB(t)

	if _, err := db.Exec(`INSERT INTO user_credits (username, balance_usd_microcents) VALUES ('alice', 1000)`); err != nil {
		t.Fatal(err)
	}
	// Simulate 500 scanned by sweep + 125 added concurrently by a tick before settlement runs.
	if _, err := db.Exec(`INSERT INTO storage_usage_accumulator (username, unbilled_microcents) VALUES ('alice', 625)`); err != nil {
		t.Fatal(err)
	}

	rate := &Rate{MicrocentsPerGiBPerHour: 1356}
	now := time.Now().UTC()
	newBal, err := settleOneUser(db, rate, now, "alice", 500, sql.NullString{})
	if err != nil {
		t.Fatalf("first settleOneUser failed: %v", err)
	}
	if newBal != 500 {
		t.Fatalf("newBal = %d, want 500", newBal)
	}

	var remaining int64
	if err := db.QueryRow(`SELECT unbilled_microcents FROM storage_usage_accumulator WHERE username = 'alice'`).Scan(&remaining); err != nil {
		t.Fatal(err)
	}
	if remaining != 125 {
		t.Fatalf("remaining accumulator = %d, want 125 (concurrent tick was wiped)", remaining)
	}

	// A second concurrent drain of 500 must fail accumulator_sufficient and leave balance untouched.
	if _, err := settleOneUser(db, rate, now, "alice", 500, sql.NullString{}); err == nil {
		t.Fatal("expected second drain of 500 to fail accumulator_sufficient, got nil")
	}
	var balance int64
	if err := db.QueryRow(`SELECT balance_usd_microcents FROM user_credits WHERE username = 'alice'`).Scan(&balance); err != nil {
		t.Fatal(err)
	}
	if balance != 500 {
		t.Fatalf("balance after failed double-drain = %d, want 500", balance)
	}
}
