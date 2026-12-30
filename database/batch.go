package database

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/rqlite/gorqlite"
)

// Stmt represents one parameterized SQL statement within an atomic batch.
type Stmt struct {
	Query      string
	Args       []interface{}
	ExpectRows bool
}

// BatchResult holds write metadata returned for a statement in ExecBatch.
type BatchResult struct {
	LastInsertID int64
	RowsAffected int64
}

// RequestStepResult holds the result of one statement in RequestBatch.
// Statements that return rows populate Columns and Rows; write statements
// populate LastInsertID and RowsAffected.
type RequestStepResult struct {
	LastInsertID int64
	RowsAffected int64
	Columns      []string
	Rows         [][]interface{}
}

// NewStmt constructs a write or DDL statement for ExecBatch or RequestBatch.
func NewStmt(query string, args ...interface{}) Stmt {
	return Stmt{Query: query, Args: args}
}

// QueryStmt constructs a SELECT or RETURNING statement for RequestBatch.
func QueryStmt(query string, args ...interface{}) Stmt {
	return Stmt{Query: query, Args: args, ExpectRows: true}
}

var validConstraintIdent = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// AssertStmts returns the rqlite-supported three-statement precondition check
// using a batch-local TEMP table with a named CHECK constraint. If conditionSQL
// evaluates to 0 or NULL, the INSERT fails with a CHECK constraint error naming
// constraintName and rqlite (or SQLite in tests) rolls back the entire batch,
// including the temporary table.
func AssertStmts(constraintName string, conditionSQL string, args ...interface{}) []Stmt {
	if !validConstraintIdent.MatchString(constraintName) {
		panic(fmt.Sprintf("database.AssertStmts: invalid constraint name %q", constraintName))
	}
	return []Stmt{
		NewStmt(fmt.Sprintf("CREATE TEMP TABLE _assert (ok INTEGER NOT NULL, CONSTRAINT %s CHECK(ok))", constraintName)),
		NewStmt("INSERT INTO _assert SELECT ("+conditionSQL+")", args...),
		NewStmt("DROP TABLE _assert"),
	}
}

// IsConstraintFailure reports whether err represents a SQLite/rqlite CHECK
// constraint failure for the given named constraint.
func IsConstraintFailure(err error, constraintName string) bool {
	if err == nil || constraintName == "" {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "CHECK constraint failed: "+constraintName) ||
		strings.Contains(msg, "constraint failed: "+constraintName)
}

// ScanInt64 converts an int64 or float64 value returned by RequestBatch
// (sqlite3 returns int64 while rqlite JSON decodes numbers as float64).
func ScanInt64(v interface{}) (int64, error) {
	switch n := v.(type) {
	case int64:
		return n, nil
	case int:
		return int64(n), nil
	case float64:
		return int64(n), nil
	default:
		return 0, fmt.Errorf("database.ScanInt64: unexpected type %T (%v)", v, v)
	}
}

// ExecBatch executes all statements atomically in a single transaction.
// Against rqlite, all statements are sent in one /db/execute?transaction HTTP
// request so Raft applies them as one atomic log entry. Against non-rqlite
// database/sql drivers (such as in-memory sqlite3 in unit tests), ExecBatch
// wraps the batch in a real SQLite transaction.
func ExecBatch(db *sql.DB, stmts ...Stmt) ([]BatchResult, error) {
	return ExecBatchContext(context.Background(), db, stmts...)
}

// ExecBatchContext is the context-aware form of ExecBatch.
func ExecBatchContext(ctx context.Context, db *sql.DB, stmts ...Stmt) ([]BatchResult, error) {
	if len(stmts) == 0 {
		return nil, nil
	}
	if db == nil {
		return nil, errors.New("database.ExecBatch: nil db")
	}

	conn, err := db.Conn(ctx)
	if err != nil {
		return nil, fmt.Errorf("database.ExecBatch: acquire conn: %w", err)
	}
	defer conn.Close()

	var rqliteConn *gorqlite.Connection
	if rawErr := conn.Raw(func(driverConn interface{}) error {
		rqliteConn = extractRqliteConnection(driverConn)
		return nil
	}); rawErr != nil {
		return nil, fmt.Errorf("database.ExecBatch: inspect driver conn: %w", rawErr)
	}

	if rqliteConn != nil {
		paramStmts, convErr := toRqliteParameterizedStatements(stmts)
		if convErr != nil {
			return nil, convErr
		}
		writeResults, writeErr := rqliteConn.WriteParameterizedContext(ctx, paramStmts)
		results := make([]BatchResult, len(writeResults))
		for i, wr := range writeResults {
			results[i] = BatchResult{
				LastInsertID: wr.LastInsertID,
				RowsAffected: wr.RowsAffected,
			}
		}
		if writeErr != nil {
			return results, writeErr
		}
		return results, nil
	}

	return execBatchSQLTx(ctx, conn, stmts)
}

// RequestBatch executes a mixed batch of writes and queries/RETURNING
// statements atomically in a single transaction. Against rqlite it uses the
// unified /db/request?transaction endpoint; against non-rqlite test drivers it
// runs inside a real SQLite transaction.
func RequestBatch(db *sql.DB, stmts ...Stmt) ([]RequestStepResult, error) {
	return RequestBatchContext(context.Background(), db, stmts...)
}

// RequestBatchContext is the context-aware form of RequestBatch.
func RequestBatchContext(ctx context.Context, db *sql.DB, stmts ...Stmt) ([]RequestStepResult, error) {
	if len(stmts) == 0 {
		return nil, nil
	}
	if db == nil {
		return nil, errors.New("database.RequestBatch: nil db")
	}

	conn, err := db.Conn(ctx)
	if err != nil {
		return nil, fmt.Errorf("database.RequestBatch: acquire conn: %w", err)
	}
	defer conn.Close()

	var rqliteConn *gorqlite.Connection
	if rawErr := conn.Raw(func(driverConn interface{}) error {
		rqliteConn = extractRqliteConnection(driverConn)
		return nil
	}); rawErr != nil {
		return nil, fmt.Errorf("database.RequestBatch: inspect driver conn: %w", rawErr)
	}

	if rqliteConn != nil {
		paramStmts, convErr := toRqliteParameterizedStatements(stmts)
		if convErr != nil {
			return nil, convErr
		}
		reqResults, reqErr := rqliteConn.RequestParameterizedContext(ctx, paramStmts)
		results := make([]RequestStepResult, len(reqResults))
		for i, rr := range reqResults {
			if rr.Err != nil {
				continue
			}
			if rr.Query != nil {
				step := RequestStepResult{Columns: rr.Query.Columns()}
				for rr.Query.Next() {
					rowSlice, sliceErr := rr.Query.Slice()
					if sliceErr != nil {
						return results, sliceErr
					}
					rowCopy := make([]interface{}, len(rowSlice))
					copy(rowCopy, rowSlice)
					step.Rows = append(step.Rows, rowCopy)
				}
				results[i] = step
			} else if rr.Write != nil {
				results[i] = RequestStepResult{
					LastInsertID: rr.Write.LastInsertID,
					RowsAffected: rr.Write.RowsAffected,
				}
			}
		}
		if reqErr != nil {
			return results, reqErr
		}
		return results, nil
	}

	return requestBatchSQLTx(ctx, conn, stmts)
}

func toRqliteParameterizedStatements(stmts []Stmt) ([]gorqlite.ParameterizedStatement, error) {
	out := make([]gorqlite.ParameterizedStatement, len(stmts))
	for i, s := range stmts {
		converted := make([]interface{}, len(s.Args))
		for j, arg := range s.Args {
			val, err := driver.DefaultParameterConverter.ConvertValue(arg)
			if err != nil {
				return nil, fmt.Errorf("database.ExecBatch: stmt %d arg %d: %w", i, j, err)
			}
			converted[j] = val
		}
		out[i] = gorqlite.ParameterizedStatement{
			Query:     s.Query,
			Arguments: converted,
		}
	}
	return out, nil
}

// execBatchSQLTx is the sole interactive-transaction fallback in the codebase,
// used only when tests execute against non-rqlite drivers such as sqlite3.
func execBatchSQLTx(ctx context.Context, conn *sql.Conn, stmts []Stmt) ([]BatchResult, error) {
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	results := make([]BatchResult, 0, len(stmts))
	for _, s := range stmts {
		res, execErr := tx.ExecContext(ctx, s.Query, s.Args...)
		if execErr != nil {
			return results, execErr
		}
		var br BatchResult
		if res != nil {
			br.LastInsertID, _ = res.LastInsertId()
			br.RowsAffected, _ = res.RowsAffected()
		}
		results = append(results, br)
	}

	if err := tx.Commit(); err != nil {
		return results, err
	}
	return results, nil
}

func requestBatchSQLTx(ctx context.Context, conn *sql.Conn, stmts []Stmt) ([]RequestStepResult, error) {
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	results := make([]RequestStepResult, 0, len(stmts))
	for _, s := range stmts {
		if s.ExpectRows {
			rows, qErr := tx.QueryContext(ctx, s.Query, s.Args...)
			if qErr != nil {
				return results, qErr
			}
			cols, colErr := rows.Columns()
			if colErr != nil {
				rows.Close()
				return results, colErr
			}
			step := RequestStepResult{Columns: cols}
			for rows.Next() {
				raw := make([]interface{}, len(cols))
				ptrs := make([]interface{}, len(cols))
				for i := range raw {
					ptrs[i] = &raw[i]
				}
				if scanErr := rows.Scan(ptrs...); scanErr != nil {
					rows.Close()
					return results, scanErr
				}
				step.Rows = append(step.Rows, raw)
			}
			if rowErr := rows.Err(); rowErr != nil {
				rows.Close()
				return results, rowErr
			}
			rows.Close()
			results = append(results, step)
			continue
		}

		res, execErr := tx.ExecContext(ctx, s.Query, s.Args...)
		if execErr != nil {
			return results, execErr
		}
		var step RequestStepResult
		if res != nil {
			step.LastInsertID, _ = res.LastInsertId()
			step.RowsAffected, _ = res.RowsAffected()
		}
		results = append(results, step)
	}

	if err := tx.Commit(); err != nil {
		return results, err
	}
	return results, nil
}
