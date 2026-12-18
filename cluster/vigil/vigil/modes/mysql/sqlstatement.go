/*
 * Copyright Octelium Labs, LLC. All rights reserved.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License version 3,
 * as published by the Free Software Foundation of the License.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

package mysql

import (
	"slices"
	"sync"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes"
	"github.com/pingcap/tidb/pkg/parser"
	"github.com/pingcap/tidb/pkg/parser/ast"
	_ "github.com/pingcap/tidb/pkg/parser/test_driver"
)

const maxParsedQueryLen = 8 * 1024
const maxSQLStatements = 32
const maxSQLStatementTables = 32

var sqlParserPool = sync.Pool{
	New: func() any {
		return parser.New()
	},
}

func getSQLStatements(query string) (ret []*corev1.AccessLog_Entry_Info_MySQL_Statement) {
	if len(query) > maxParsedQueryLen {
		return nil
	}

	defer modes.Recover(func(any) {
		ret = nil
	})

	p := sqlParserPool.Get().(*parser.Parser)
	stmts, _, err := p.ParseSQL(query)
	if err != nil {
		sqlParserPool.Put(p)
		return nil
	}

	for _, stmt := range stmts[:min(len(stmts), maxSQLStatements)] {
		verb, hasWhere := getSQLStatementVerb(stmt)
		ret = append(ret, &corev1.AccessLog_Entry_Info_MySQL_Statement{
			Verb:     verb,
			Tables:   getSQLStatementTables(stmt),
			HasWhere: hasWhere,
		})
	}

	sqlParserPool.Put(p)

	return ret
}

func getSQLStatementVerb(stmt ast.StmtNode) (corev1.AccessLog_Entry_Info_MySQL_Statement_Verb, bool) {
	switch s := stmt.(type) {
	case *ast.SelectStmt:
		return corev1.AccessLog_Entry_Info_MySQL_Statement_SELECT, s.Where != nil
	case *ast.SetOprStmt:
		return corev1.AccessLog_Entry_Info_MySQL_Statement_SELECT, false
	case *ast.InsertStmt:
		if s.IsReplace {
			return corev1.AccessLog_Entry_Info_MySQL_Statement_REPLACE, false
		}
		return corev1.AccessLog_Entry_Info_MySQL_Statement_INSERT, false
	case *ast.UpdateStmt:
		return corev1.AccessLog_Entry_Info_MySQL_Statement_UPDATE, s.Where != nil
	case *ast.DeleteStmt:
		return corev1.AccessLog_Entry_Info_MySQL_Statement_DELETE, s.Where != nil
	case *ast.TruncateTableStmt:
		return corev1.AccessLog_Entry_Info_MySQL_Statement_TRUNCATE, false
	case *ast.DropTableStmt, *ast.DropDatabaseStmt, *ast.DropIndexStmt, *ast.DropUserStmt,
		*ast.DropSequenceStmt, *ast.DropProcedureStmt:
		return corev1.AccessLog_Entry_Info_MySQL_Statement_DROP, false
	case *ast.AlterTableStmt, *ast.AlterDatabaseStmt, *ast.AlterUserStmt,
		*ast.AlterSequenceStmt, *ast.AlterInstanceStmt, *ast.RenameTableStmt,
		*ast.RenameUserStmt:
		return corev1.AccessLog_Entry_Info_MySQL_Statement_ALTER, false
	case *ast.CreateTableStmt, *ast.CreateDatabaseStmt, *ast.CreateIndexStmt,
		*ast.CreateViewStmt, *ast.CreateUserStmt, *ast.CreateSequenceStmt,
		*ast.ProcedureInfo:
		return corev1.AccessLog_Entry_Info_MySQL_Statement_CREATE, false
	case *ast.GrantStmt, *ast.GrantRoleStmt, *ast.GrantProxyStmt:
		return corev1.AccessLog_Entry_Info_MySQL_Statement_GRANT, false
	case *ast.RevokeStmt, *ast.RevokeRoleStmt:
		return corev1.AccessLog_Entry_Info_MySQL_Statement_REVOKE, false
	case *ast.LoadDataStmt:
		return corev1.AccessLog_Entry_Info_MySQL_Statement_LOAD_DATA, false
	default:
		return corev1.AccessLog_Entry_Info_MySQL_Statement_OTHER, false
	}
}

type tableCollector struct {
	tables   []*ast.TableName
	cteNames map[string]bool
}

func (c *tableCollector) Enter(n ast.Node) (ast.Node, bool) {
	switch node := n.(type) {
	case *ast.TableName:
		c.tables = append(c.tables, node)
	case *ast.CommonTableExpression:
		c.cteNames[node.Name.L] = true
	case *ast.DeleteTableList:
		return n, true
	}

	return n, false
}

func (c *tableCollector) Leave(n ast.Node) (ast.Node, bool) {
	return n, true
}

func getSQLStatementTables(stmt ast.StmtNode) []string {
	c := &tableCollector{
		cteNames: make(map[string]bool),
	}
	stmt.Accept(c)

	var ret []string
	for _, table := range c.tables {
		if table.Schema.L == "" && c.cteNames[table.Name.L] {
			continue
		}

		name := table.Name.O
		if table.Schema.O != "" {
			name = table.Schema.O + "." + name
		}

		if name == "" || len(ret) >= maxSQLStatementTables || slices.Contains(ret, name) {
			continue
		}
		ret = append(ret, name)
	}

	return ret
}
