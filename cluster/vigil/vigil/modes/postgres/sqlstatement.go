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

package postgres

import (
	"slices"
	"strings"

	"github.com/octelium/octelium/apis/main/corev1"
	pg_query "github.com/pganalyze/pg_query_go/v6"
	"google.golang.org/protobuf/reflect/protoreflect"
)

const maxParsedQueryLen = 8 * 1024
const maxSQLStatements = 32
const maxSQLStatementTables = 32

var nodeOneof = (&pg_query.Node{}).ProtoReflect().Descriptor().Oneofs().ByName("node")

func getSQLStatements(query string) []*corev1.AccessLog_Entry_Info_Postgres_Statement {
	if len(query) > maxParsedQueryLen {
		return nil
	}

	res, err := pg_query.Parse(query)
	if err != nil {
		return nil
	}

	var ret []*corev1.AccessLog_Entry_Info_Postgres_Statement
	for _, stmt := range res.Stmts {
		ret = appendSQLStatements(ret, stmt.Stmt)
	}

	return ret
}

func appendSQLStatements(stmts []*corev1.AccessLog_Entry_Info_Postgres_Statement,
	node *pg_query.Node) []*corev1.AccessLog_Entry_Info_Postgres_Statement {
	if len(stmts) >= maxSQLStatements {
		return stmts
	}

	verb, hasWhere := getSQLStatementVerb(node)
	stmts = append(stmts, &corev1.AccessLog_Entry_Info_Postgres_Statement{
		Verb:     verb,
		Tables:   getSQLStatementTables(node),
		HasWhere: hasWhere,
	})

	for _, cte := range getWithClause(node).GetCtes() {
		query := cte.GetCommonTableExpr().GetCtequery()
		switch query.GetNode().(type) {
		case *pg_query.Node_InsertStmt, *pg_query.Node_UpdateStmt,
			*pg_query.Node_DeleteStmt, *pg_query.Node_MergeStmt:
			stmts = appendSQLStatements(stmts, query)
		}
	}

	return stmts
}

func getSQLStatementVerb(node *pg_query.Node) (corev1.AccessLog_Entry_Info_Postgres_Statement_Verb, bool) {
	switch n := node.GetNode().(type) {
	case *pg_query.Node_SelectStmt:
		if n.SelectStmt.IntoClause != nil {
			return corev1.AccessLog_Entry_Info_Postgres_Statement_CREATE, false
		}
		return corev1.AccessLog_Entry_Info_Postgres_Statement_SELECT, n.SelectStmt.WhereClause != nil
	case *pg_query.Node_InsertStmt:
		return corev1.AccessLog_Entry_Info_Postgres_Statement_INSERT, false
	case *pg_query.Node_UpdateStmt:
		return corev1.AccessLog_Entry_Info_Postgres_Statement_UPDATE, n.UpdateStmt.WhereClause != nil
	case *pg_query.Node_DeleteStmt:
		return corev1.AccessLog_Entry_Info_Postgres_Statement_DELETE, n.DeleteStmt.WhereClause != nil
	case *pg_query.Node_MergeStmt:
		return corev1.AccessLog_Entry_Info_Postgres_Statement_MERGE, false
	case *pg_query.Node_TruncateStmt:
		return corev1.AccessLog_Entry_Info_Postgres_Statement_TRUNCATE, false
	case *pg_query.Node_CopyStmt:
		return corev1.AccessLog_Entry_Info_Postgres_Statement_COPY, false
	case *pg_query.Node_GrantStmt:
		return getGrantVerb(n.GrantStmt.IsGrant), false
	case *pg_query.Node_GrantRoleStmt:
		return getGrantVerb(n.GrantRoleStmt.IsGrant), false
	case *pg_query.Node_IndexStmt, *pg_query.Node_ViewStmt, *pg_query.Node_RuleStmt,
		*pg_query.Node_DefineStmt, *pg_query.Node_CompositeTypeStmt:
		return corev1.AccessLog_Entry_Info_Postgres_Statement_CREATE, false
	case *pg_query.Node_RenameStmt:
		return corev1.AccessLog_Entry_Info_Postgres_Statement_ALTER, false
	}

	fd := node.ProtoReflect().WhichOneof(nodeOneof)
	if fd == nil {
		return corev1.AccessLog_Entry_Info_Postgres_Statement_OTHER, false
	}

	switch name := string(fd.Message().Name()); {
	case strings.HasPrefix(name, "Create"):
		return corev1.AccessLog_Entry_Info_Postgres_Statement_CREATE, false
	case strings.HasPrefix(name, "Alter"):
		return corev1.AccessLog_Entry_Info_Postgres_Statement_ALTER, false
	case strings.HasPrefix(name, "Drop"):
		return corev1.AccessLog_Entry_Info_Postgres_Statement_DROP, false
	default:
		return corev1.AccessLog_Entry_Info_Postgres_Statement_OTHER, false
	}
}

func getGrantVerb(isGrant bool) corev1.AccessLog_Entry_Info_Postgres_Statement_Verb {
	if isGrant {
		return corev1.AccessLog_Entry_Info_Postgres_Statement_GRANT
	}
	return corev1.AccessLog_Entry_Info_Postgres_Statement_REVOKE
}

func getWithClause(node *pg_query.Node) *pg_query.WithClause {
	switch n := node.GetNode().(type) {
	case *pg_query.Node_SelectStmt:
		return n.SelectStmt.WithClause
	case *pg_query.Node_InsertStmt:
		return n.InsertStmt.WithClause
	case *pg_query.Node_UpdateStmt:
		return n.UpdateStmt.WithClause
	case *pg_query.Node_DeleteStmt:
		return n.DeleteStmt.WithClause
	case *pg_query.Node_MergeStmt:
		return n.MergeStmt.WithClause
	default:
		return nil
	}
}

func getSQLStatementTables(node *pg_query.Node) []string {
	var rangeVars []*pg_query.RangeVar
	var dropped [][]*pg_query.Node
	cteNames := make(map[string]bool)

	walkSQLNode(node.ProtoReflect(), func(m protoreflect.Message) {
		switch msg := m.Interface().(type) {
		case *pg_query.RangeVar:
			rangeVars = append(rangeVars, msg)
		case *pg_query.CommonTableExpr:
			cteNames[msg.Ctename] = true
		case *pg_query.DropStmt:
			switch msg.RemoveType {
			case pg_query.ObjectType_OBJECT_TABLE, pg_query.ObjectType_OBJECT_VIEW,
				pg_query.ObjectType_OBJECT_MATVIEW, pg_query.ObjectType_OBJECT_FOREIGN_TABLE,
				pg_query.ObjectType_OBJECT_SEQUENCE, pg_query.ObjectType_OBJECT_INDEX:
				for _, obj := range msg.Objects {
					dropped = append(dropped, obj.GetList().GetItems())
				}
			}
		}
	})

	var ret []string
	for _, rv := range rangeVars {
		if rv.Catalogname == "" && rv.Schemaname == "" && cteNames[rv.Relname] {
			continue
		}
		ret = appendTable(ret, joinNames(rv.Catalogname, rv.Schemaname, rv.Relname))
	}

	for _, items := range dropped {
		var names []string
		for _, item := range items {
			names = append(names, item.GetString_().GetSval())
		}
		ret = appendTable(ret, joinNames(names...))
	}

	return ret
}

func walkSQLNode(m protoreflect.Message, fn func(protoreflect.Message)) {
	fn(m)
	m.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		switch {
		case fd.Message() == nil || fd.IsMap():
		case fd.IsList():
			for i := range v.List().Len() {
				walkSQLNode(v.List().Get(i).Message(), fn)
			}
		default:
			walkSQLNode(v.Message(), fn)
		}
		return true
	})
}

func joinNames(names ...string) string {
	return strings.Join(slices.DeleteFunc(names, func(name string) bool {
		return name == ""
	}), ".")
}

func appendTable(tables []string, name string) []string {
	if name == "" || len(tables) >= maxSQLStatementTables || slices.Contains(tables, name) {
		return tables
	}

	return append(tables, name)
}
