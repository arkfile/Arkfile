package arkfilechecks

import (
	"go/ast"
	"go/types"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/tools/go/analysis"
)

const arkfileDatabasePath = "github.com/arkfile/Arkfile/database"
const gorqliteStdlibPath = "github.com/rqlite/gorqlite/stdlib"

// NoInteractiveTxAnalyzer enforces rqlite's single-batch transaction model.
// Interactive database/sql transactions (db.Begin, db.BeginTx, conn.BeginTx,
// and *sql.Tx) are silent no-ops under gorqlite/stdlib and fail loudly under
// Arkfile's strict rqlite driver. Multi-statement atomicity must use
// database.ExecBatch or database.RequestBatch.
var NoInteractiveTxAnalyzer = &analysis.Analyzer{
	Name: "arknotx",
	Doc:  "rejects interactive database/sql transactions and direct gorqlite/stdlib imports outside package database",
	Run:  runNoInteractiveTx,
}

func runNoInteractiveTx(pass *analysis.Pass) (interface{}, error) {
	isDatabasePkg := pass.Pkg != nil && pass.Pkg.Path() == arkfileDatabasePath

	for _, file := range pass.Files {
		filename := filepath.Base(pass.Fset.Position(file.Pos()).Filename)
		if isDatabasePkg && (filename == "batch.go" || filename == "driver.go" || strings.HasSuffix(filename, "_test.go")) {
			continue
		}

		// Reject direct imports of github.com/rqlite/gorqlite/stdlib outside database/driver.go.
		for _, imp := range file.Imports {
			path, err := strconv.Unquote(imp.Path.Value)
			if err == nil && path == gorqliteStdlibPath {
				pass.Reportf(imp.Pos(), "do not import %s directly; open rqlite via package database", gorqliteStdlibPath)
			}
		}

		ast.Inspect(file, func(node ast.Node) bool {
			switch n := node.(type) {
			case *ast.CallExpr:
				fn := calledFunction(pass, n)
				if isInteractiveTxBeginCall(fn) {
					pass.Reportf(n.Pos(), "interactive database/sql transactions (%s) are unsupported on rqlite; use database.ExecBatch or database.RequestBatch", fn.FullName())
				}
			case *ast.StarExpr:
				if isSQLTxPointerType(pass.TypesInfo.TypeOf(n)) {
					pass.Reportf(n.Pos(), "*database/sql.Tx is unsupported on rqlite; build database.Stmt values for database.ExecBatch or database.RequestBatch")
				}
			}
			return true
		})
	}
	return nil, nil
}

func isInteractiveTxBeginCall(fn *types.Func) bool {
	if fn == nil || fn.Pkg() == nil || fn.Pkg().Path() != "database/sql" {
		return false
	}
	name := fn.Name()
	if name != "Begin" && name != "BeginTx" {
		return false
	}
	sig, ok := fn.Type().(*types.Signature)
	if !ok || sig.Recv() == nil {
		return false
	}
	recvType := sig.Recv().Type()
	if ptr, ok := recvType.(*types.Pointer); ok {
		recvType = ptr.Elem()
	}
	named, ok := recvType.(*types.Named)
	if !ok || named.Obj() == nil {
		return false
	}
	recvName := named.Obj().Name()
	return recvName == "DB" || recvName == "Conn"
}

func isSQLTxPointerType(t types.Type) bool {
	ptr, ok := t.(*types.Pointer)
	if !ok {
		return false
	}
	named, ok := ptr.Elem().(*types.Named)
	if !ok || named.Obj() == nil || named.Obj().Pkg() == nil {
		return false
	}
	return named.Obj().Pkg().Path() == "database/sql" && named.Obj().Name() == "Tx"
}
