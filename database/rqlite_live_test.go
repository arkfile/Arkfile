package database

import (
	"context"
	"database/sql/driver"
	"errors"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"
)

func sqlTxOptionsZero() driver.TxOptions {
	return driver.TxOptions{}
}

// TestLiveRqliteBatchTransactions verifies real rqlite transaction behavior
// against a running rqlited instance when ARKFILE_LIVE_RQLITE_TEST=1 is set
// alongside RQLITE_USERNAME and RQLITE_PASSWORD (and optional RQLITE_NODES).
// online-integrity-test.sh runs this test automatically under fdre2e.sh.
func TestLiveRqliteBatchTransactions(t *testing.T) {
	if os.Getenv("ARKFILE_LIVE_RQLITE_TEST") != "1" {
		t.Skip("set ARKFILE_LIVE_RQLITE_TEST=1 with RQLITE_USERNAME and RQLITE_PASSWORD to run live rqlite tests")
	}

	db, err := OpenMaintenanceDB()
	if err != nil {
		t.Fatalf("OpenMaintenanceDB: %v", err)
	}
	defer db.Close()

	// 1. Verify interactive database/sql transactions fail loudly on rqlite.
	if _, err := db.Begin(); !errors.Is(err, ErrInteractiveTxUnsupported) {
		t.Fatalf("db.Begin() on live rqlite = %v, want %v", err, ErrInteractiveTxUnsupported)
	}
	if _, err := db.BeginTx(context.Background(), nil); !errors.Is(err, ErrInteractiveTxUnsupported) {
		t.Fatalf("db.BeginTx() on live rqlite = %v, want %v", err, ErrInteractiveTxUnsupported)
	}

	tableName := fmt.Sprintf("arkfile_tx_regression_%d", time.Now().UnixNano())
	if _, err := db.Exec(fmt.Sprintf(`CREATE TABLE %s (id TEXT PRIMARY KEY, balance INTEGER NOT NULL)`, tableName)); err != nil {
		t.Fatalf("create temp regression table: %v", err)
	}
	t.Cleanup(func() {
		_, _ = db.Exec(fmt.Sprintf(`DROP TABLE IF EXISTS %s`, tableName))
	})

	// 2. Verify multi-statement ExecBatch rolls back earlier writes on a later constraint failure.
	_, err = ExecBatch(db,
		NewStmt(fmt.Sprintf(`INSERT INTO %s (id, balance) VALUES (?, ?)`, tableName), "row1", 100),
		NewStmt(fmt.Sprintf(`INSERT INTO %s (id, balance) VALUES (?, ?)`, tableName), "row1", 200),
	)
	if err == nil {
		t.Fatal("expected duplicate key error in live rqlite ExecBatch, got nil")
	}

	var rowCount int
	if err := db.QueryRow(fmt.Sprintf(`SELECT COUNT(*) FROM %s`, tableName)).Scan(&rowCount); err != nil {
		t.Fatalf("count rows after rollback: %v", err)
	}
	if rowCount != 0 {
		t.Fatalf("live rqlite did not roll back failed batch: got %d rows, want 0", rowCount)
	}

	// 3. Verify named TEMP TABLE _assert CHECK failure rolls back cleanly on live rqlite.
	if _, err := db.Exec(fmt.Sprintf(`INSERT INTO %s (id, balance) VALUES (?, ?)`, tableName), "acct", 50); err != nil {
		t.Fatalf("seed acct: %v", err)
	}
	assertFailStmts := append(
		[]Stmt{NewStmt(fmt.Sprintf(`UPDATE %s SET balance = balance + 25 WHERE id = ?`, tableName), "acct")},
		AssertStmts("balance_at_least_100", fmt.Sprintf(`EXISTS(SELECT 1 FROM %s WHERE id = ? AND balance >= 100)`, tableName), "acct")...,
	)
	_, err = ExecBatch(db, assertFailStmts...)
	if err == nil {
		t.Fatal("expected CHECK constraint failure on live rqlite, got nil")
	}
	if !IsConstraintFailure(err, "balance_at_least_100") {
		t.Fatalf("expected named constraint balance_at_least_100 in error, got: %v", err)
	}
	var balF float64
	if err := db.QueryRow(fmt.Sprintf(`SELECT balance FROM %s WHERE id = ?`, tableName), "acct").Scan(&balF); err != nil {
		t.Fatalf("read acct balance after rollback: %v", err)
	}
	if int64(balF) != 50 {
		t.Fatalf("balance after assertion rollback = %d, want 50", int64(balF))
	}

	// 4. Verify concurrent atomic SQL increments never lose updates on live rqlite.
	const workers = 12
	var wg sync.WaitGroup
	errCh := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, bErr := ExecBatch(db,
				NewStmt(fmt.Sprintf(`UPDATE %s SET balance = balance + 10 WHERE id = ?`, tableName), "acct"),
			)
			if bErr != nil {
				errCh <- bErr
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for bErr := range errCh {
		t.Fatalf("concurrent live rqlite batch update failed: %v", bErr)
	}

	if err := db.QueryRow(fmt.Sprintf(`SELECT balance FROM %s WHERE id = ?`, tableName), "acct").Scan(&balF); err != nil {
		t.Fatalf("read acct balance after concurrent increments: %v", err)
	}
	wantBal := int64(50 + workers*10)
	if int64(balF) != wantBal {
		t.Fatalf("concurrent balance = %d, want %d (lost update detected)", int64(balF), wantBal)
	}

	// 5. Verify RequestBatch with RETURNING on live rqlite /db/request?transaction.
	reqRes, err := RequestBatch(db,
		QueryStmt(fmt.Sprintf(`UPDATE %s SET balance = balance + 5 WHERE id = ? RETURNING balance`, tableName), "acct"),
	)
	if err != nil {
		t.Fatalf("RequestBatch RETURNING on live rqlite failed: %v", err)
	}
	if len(reqRes) != 1 || len(reqRes[0].Rows) != 1 || len(reqRes[0].Rows[0]) != 1 {
		t.Fatalf("unexpected RequestBatch RETURNING shape: %+v", reqRes)
	}
	var retBal int64
	switch v := reqRes[0].Rows[0][0].(type) {
	case int64:
		retBal = v
	case float64:
		retBal = int64(v)
	default:
		t.Fatalf("unexpected RETURNING value type %T (%v)", v, v)
	}
	if retBal != wantBal+5 {
		t.Fatalf("RETURNING balance = %d, want %d", retBal, wantBal+5)
	}
}
