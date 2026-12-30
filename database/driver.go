package database

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"

	"github.com/rqlite/gorqlite"
	rqlitestdlib "github.com/rqlite/gorqlite/stdlib"
)

// RqliteDriverName is the database/sql driver name used by Arkfile for rqlite.
// It wraps gorqlite/stdlib so normal queries and single-statement writes work
// unchanged, while interactive Begin/BeginTx calls fail loudly instead of
// silently succeeding as no-ops.
const RqliteDriverName = "arkfile-rqlite"

// ErrInteractiveTxUnsupported is returned when code attempts to open an
// interactive database/sql transaction against rqlite. Multi-statement atomicity
// must use ExecBatch or RequestBatch so rqlite executes the entire batch in a
// single Raft log entry with ?transaction.
var ErrInteractiveTxUnsupported = errors.New("rqlite does not support interactive database/sql transactions; use database.ExecBatch or database.RequestBatch")

func init() {
	sql.Register(RqliteDriverName, &strictRqliteDriver{})
}

type strictRqliteDriver struct{}

func (d *strictRqliteDriver) Open(name string) (driver.Conn, error) {
	conn, err := gorqlite.Open(name)
	if err != nil {
		return nil, err
	}
	if err := conn.SetExecutionWithTransaction(true); err != nil {
		conn.Close()
		return nil, err
	}
	return &strictRqliteConn{Conn: &rqlitestdlib.Conn{Connection: conn}}, nil
}

type strictRqliteConn struct {
	*rqlitestdlib.Conn
}

var (
	_ driver.Conn        = (*strictRqliteConn)(nil)
	_ driver.ConnBeginTx = (*strictRqliteConn)(nil)
)

func (c *strictRqliteConn) Begin() (driver.Tx, error) {
	return nil, ErrInteractiveTxUnsupported
}

func (c *strictRqliteConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	return nil, ErrInteractiveTxUnsupported
}

func extractRqliteConnection(driverConn interface{}) *gorqlite.Connection {
	switch c := driverConn.(type) {
	case *strictRqliteConn:
		if c != nil && c.Conn != nil {
			return c.Conn.Connection
		}
	case *rqlitestdlib.Conn:
		if c != nil {
			return c.Connection
		}
	}
	return nil
}
