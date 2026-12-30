package database

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	_ "github.com/mattn/go-sqlite3"
)

func openTestSQLiteDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		t.Fatalf("open sqlite3: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestStrictRqliteDriverRejectsInteractiveBegin(t *testing.T) {
	conn := &strictRqliteConn{}
	if _, err := conn.Begin(); !errors.Is(err, ErrInteractiveTxUnsupported) {
		t.Fatalf("Begin() error = %v, want %v", err, ErrInteractiveTxUnsupported)
	}
	if _, err := conn.BeginTx(context.Background(), sqlTxOptionsZero()); !errors.Is(err, ErrInteractiveTxUnsupported) {
		t.Fatalf("BeginTx() error = %v, want %v", err, ErrInteractiveTxUnsupported)
	}
}

func TestExecBatchRollbackOnFailure(t *testing.T) {
	db := openTestSQLiteDB(t)
	if _, err := db.Exec(`CREATE TABLE items (id TEXT PRIMARY KEY, val INTEGER NOT NULL)`); err != nil {
		t.Fatal(err)
	}

	_, err := ExecBatch(db,
		NewStmt(`INSERT INTO items (id, val) VALUES (?, ?)`, "a", 1),
		NewStmt(`INSERT INTO items (id, val) VALUES (?, ?)`, "a", 2), // violates PRIMARY KEY
	)
	if err == nil {
		t.Fatal("expected duplicate key error, got nil")
	}

	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM items`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("expected rollback to leave 0 rows, got %d", count)
	}
}

func TestExecBatchAssertStmtsSuccessAndRollback(t *testing.T) {
	db := openTestSQLiteDB(t)
	if _, err := db.Exec(`CREATE TABLE tokens (id TEXT PRIMARY KEY, consumed INTEGER NOT NULL DEFAULT 0)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE audit (note TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO tokens (id, consumed) VALUES ('t1', 0)`); err != nil {
		t.Fatal(err)
	}

	// First batch succeeds because token is unconsumed.
	stmts := append(
		AssertStmts("token_unconsumed", `EXISTS(SELECT 1 FROM tokens WHERE id = ? AND consumed = 0)`, "t1"),
		NewStmt(`UPDATE tokens SET consumed = 1 WHERE id = ?`, "t1"),
		NewStmt(`INSERT INTO audit (note) VALUES (?)`, "claimed"),
	)
	if _, err := ExecBatch(db, stmts...); err != nil {
		t.Fatalf("first ExecBatch failed: %v", err)
	}

	// Second batch must fail the named CHECK constraint and roll back any writes.
	stmts2 := append(
		[]Stmt{NewStmt(`INSERT INTO audit (note) VALUES (?)`, "should_rollback")},
		AssertStmts("token_unconsumed", `EXISTS(SELECT 1 FROM tokens WHERE id = ? AND consumed = 0)`, "t1")...,
	)
	_, err := ExecBatch(db, stmts2...)
	if err == nil {
		t.Fatal("expected assertion failure on second batch, got nil")
	}
	if !IsConstraintFailure(err, "token_unconsumed") {
		t.Fatalf("expected IsConstraintFailure(token_unconsumed), got: %v", err)
	}

	var auditCount int
	if err := db.QueryRow(`SELECT COUNT(*) FROM audit`).Scan(&auditCount); err != nil {
		t.Fatal(err)
	}
	if auditCount != 1 {
		t.Fatalf("expected 1 audit row after rollback, got %d", auditCount)
	}
}

func TestRequestBatchReturning(t *testing.T) {
	db := openTestSQLiteDB(t)
	if _, err := db.Exec(`CREATE TABLE counters (name TEXT PRIMARY KEY, n INTEGER NOT NULL)`); err != nil {
		t.Fatal(err)
	}

	results, err := RequestBatch(db,
		QueryStmt(`INSERT INTO counters (name, n) VALUES (?, 1) ON CONFLICT(name) DO UPDATE SET n = n + 1 RETURNING n`, "hits"),
		QueryStmt(`INSERT INTO counters (name, n) VALUES (?, 1) ON CONFLICT(name) DO UPDATE SET n = n + 1 RETURNING n`, "hits"),
	)
	if err != nil {
		t.Fatalf("RequestBatch failed: %v", err)
	}
	if len(results) != 2 || len(results[1].Rows) != 1 || len(results[1].Rows[0]) != 1 {
		t.Fatalf("unexpected RequestBatch results: %+v", results)
	}
	if got, ok := results[1].Rows[0][0].(int64); !ok || got != 2 {
		t.Fatalf("expected returned counter = 2, got %T (%v)", results[1].Rows[0][0], results[1].Rows[0][0])
	}
}
