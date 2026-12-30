package notxfixture

import (
	"context"
	"database/sql"
)

func badBegin(db *sql.DB) {
	_, _ = db.Begin() // want "interactive database/sql transactions .* are unsupported on rqlite"
}

func badBeginTx(db *sql.DB) {
	_, _ = db.BeginTx(context.Background(), nil) // want "interactive database/sql transactions .* are unsupported on rqlite"
}

func badConnBeginTx(conn *sql.Conn) {
	_, _ = conn.BeginTx(context.Background(), nil) // want "interactive database/sql transactions .* are unsupported on rqlite"
}

func badTxParam(tx *sql.Tx) { // want "\\*database/sql\\.Tx is unsupported on rqlite"
	_ = tx
}

func okDirectExec(db *sql.DB) {
	_, _ = db.Exec("SELECT 1")
}
