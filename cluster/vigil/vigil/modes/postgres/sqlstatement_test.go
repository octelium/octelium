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
	"fmt"
	"strings"
	"testing"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/stretchr/testify/assert"
)

type testSQLStatement struct {
	verb     corev1.AccessLog_Entry_Info_Postgres_Statement_Verb
	tables   []string
	hasWhere bool
}

func assertSQLStatements(t *testing.T, query string, expected []testSQLStatement) {
	stmts := getSQLStatements(query)
	if !assert.Len(t, stmts, len(expected), query) {
		return
	}

	for i, stmt := range stmts {
		assert.Equal(t, expected[i].verb, stmt.Verb, query)
		assert.ElementsMatch(t, expected[i].tables, stmt.Tables, query)
		assert.Equal(t, expected[i].hasWhere, stmt.HasWhere, query)
	}
}

func TestGetSQLStatements(t *testing.T) {
	const (
		verbSelect   = corev1.AccessLog_Entry_Info_Postgres_Statement_SELECT
		verbInsert   = corev1.AccessLog_Entry_Info_Postgres_Statement_INSERT
		verbUpdate   = corev1.AccessLog_Entry_Info_Postgres_Statement_UPDATE
		verbDelete   = corev1.AccessLog_Entry_Info_Postgres_Statement_DELETE
		verbMerge    = corev1.AccessLog_Entry_Info_Postgres_Statement_MERGE
		verbTruncate = corev1.AccessLog_Entry_Info_Postgres_Statement_TRUNCATE
		verbDrop     = corev1.AccessLog_Entry_Info_Postgres_Statement_DROP
		verbAlter    = corev1.AccessLog_Entry_Info_Postgres_Statement_ALTER
		verbCreate   = corev1.AccessLog_Entry_Info_Postgres_Statement_CREATE
		verbGrant    = corev1.AccessLog_Entry_Info_Postgres_Statement_GRANT
		verbRevoke   = corev1.AccessLog_Entry_Info_Postgres_Statement_REVOKE
		verbCopy     = corev1.AccessLog_Entry_Info_Postgres_Statement_COPY
		verbOther    = corev1.AccessLog_Entry_Info_Postgres_Statement_OTHER
	)

	for _, arg := range []struct {
		query    string
		expected []testSQLStatement
	}{
		{"SELECT 1", []testSQLStatement{{verb: verbSelect}}},
		{"select * from users where id = $1", []testSQLStatement{
			{verb: verbSelect, tables: []string{"users"}, hasWhere: true},
		}},
		{"SELECT * FROM a JOIN a AS b ON true", []testSQLStatement{
			{verb: verbSelect, tables: []string{"a"}},
		}},
		{"SELECT * FROM db.s.t", []testSQLStatement{
			{verb: verbSelect, tables: []string{"db.s.t"}},
		}},
		{"SELECT 1 FROM a UNION SELECT 2 FROM b WHERE true", []testSQLStatement{
			{verb: verbSelect, tables: []string{"a", "b"}},
		}},
		{"DELETE FROM users", []testSQLStatement{
			{verb: verbDelete, tables: []string{"users"}},
		}},
		{"delete from public.users where id in (select id from bad)", []testSQLStatement{
			{verb: verbDelete, tables: []string{"public.users", "bad"}, hasWhere: true},
		}},
		{"UPDATE accounts SET balance = (SELECT 0 FROM b WHERE b.id = 1)", []testSQLStatement{
			{verb: verbUpdate, tables: []string{"accounts", "b"}},
		}},
		{`UPDATE "Users" SET a = 1 WHERE CURRENT OF c`, []testSQLStatement{
			{verb: verbUpdate, tables: []string{"Users"}, hasWhere: true},
		}},
		{"INSERT INTO a SELECT * FROM b", []testSQLStatement{
			{verb: verbInsert, tables: []string{"a", "b"}},
		}},
		{"MERGE INTO t USING s ON t.id = s.id WHEN MATCHED THEN DELETE", []testSQLStatement{
			{verb: verbMerge, tables: []string{"t", "s"}},
		}},
		{"TRUNCATE a, b; DROP TABLE IF EXISTS c, s.d", []testSQLStatement{
			{verb: verbTruncate, tables: []string{"a", "b"}},
			{verb: verbDrop, tables: []string{"c", "s.d"}},
		}},
		{"/* comment */ DROP VIEW v -- trailing", []testSQLStatement{
			{verb: verbDrop, tables: []string{"v"}},
		}},
		{"DROP INDEX idx", []testSQLStatement{
			{verb: verbDrop, tables: []string{"idx"}},
		}},
		{"DROP DATABASE prod", []testSQLStatement{{verb: verbDrop}}},
		{"DROP FUNCTION f(int)", []testSQLStatement{{verb: verbDrop}}},
		{"DROP ROLE r", []testSQLStatement{{verb: verbDrop}}},
		{"DROP OWNED BY r", []testSQLStatement{{verb: verbDrop}}},
		{"WITH d AS (DELETE FROM users RETURNING *) SELECT * FROM d", []testSQLStatement{
			{verb: verbSelect, tables: []string{"users"}},
			{verb: verbDelete, tables: []string{"users"}},
		}},
		{"WITH x AS (SELECT * FROM t) SELECT * FROM x JOIN y ON true", []testSQLStatement{
			{verb: verbSelect, tables: []string{"t", "y"}},
		}},
		{"WITH m AS (UPDATE a SET x = 1 WHERE id = 2 RETURNING *) INSERT INTO b SELECT * FROM m", []testSQLStatement{
			{verb: verbInsert, tables: []string{"a", "b"}},
			{verb: verbUpdate, tables: []string{"a"}, hasWhere: true},
		}},
		{"COPY users TO STDOUT", []testSQLStatement{
			{verb: verbCopy, tables: []string{"users"}},
		}},
		{"GRANT SELECT ON users TO bob", []testSQLStatement{
			{verb: verbGrant, tables: []string{"users"}},
		}},
		{"GRANT admin TO bob", []testSQLStatement{{verb: verbGrant}}},
		{"REVOKE admin FROM bob", []testSQLStatement{{verb: verbRevoke}}},
		{"REVOKE ALL ON users FROM bob", []testSQLStatement{
			{verb: verbRevoke, tables: []string{"users"}},
		}},
		{"ALTER TABLE users ADD COLUMN x int", []testSQLStatement{
			{verb: verbAlter, tables: []string{"users"}},
		}},
		{"ALTER TABLE a RENAME TO b", []testSQLStatement{
			{verb: verbAlter, tables: []string{"a"}},
		}},
		{"ALTER SYSTEM SET work_mem = '1GB'", []testSQLStatement{{verb: verbAlter}}},
		{"ALTER ROLE r SUPERUSER", []testSQLStatement{{verb: verbAlter}}},
		{"CREATE TABLE t (id int)", []testSQLStatement{
			{verb: verbCreate, tables: []string{"t"}},
		}},
		{"CREATE INDEX i ON t (id)", []testSQLStatement{
			{verb: verbCreate, tables: []string{"t"}},
		}},
		{"CREATE VIEW v AS SELECT * FROM t", []testSQLStatement{
			{verb: verbCreate, tables: []string{"v", "t"}},
		}},
		{"CREATE ROLE r", []testSQLStatement{{verb: verbCreate}}},
		{"SELECT * INTO newt FROM users WHERE true", []testSQLStatement{
			{verb: verbCreate, tables: []string{"newt", "users"}},
		}},
		{"BEGIN; COMMIT", []testSQLStatement{{verb: verbOther}, {verb: verbOther}}},
		{"SET search_path TO s", []testSQLStatement{{verb: verbOther}}},
		{"EXPLAIN ANALYZE DELETE FROM users", []testSQLStatement{
			{verb: verbOther, tables: []string{"users"}},
		}},
		{"DO $$ BEGIN DELETE FROM users; END $$", []testSQLStatement{{verb: verbOther}}},
		{"SELEC 1", nil},
		{"SELECT 'unterminated", nil},
		{"", nil},
		{";", nil},
	} {
		assertSQLStatements(t, arg.query, arg.expected)
	}
}

func TestGetSQLStatementsLimits(t *testing.T) {
	{
		query := "DROP TABLE users; --" + strings.Repeat("a", maxParsedQueryLen)
		assert.Nil(t, getSQLStatements(query))
		assert.Len(t, getSQLStatements(query[:maxParsedQueryLen]), 1)
	}

	{
		stmts := getSQLStatements(strings.Repeat("SELECT 1;", maxSQLStatements+5))
		assert.Len(t, stmts, maxSQLStatements)
	}

	{
		var ctes []string
		for i := range maxSQLStatements + 5 {
			ctes = append(ctes, fmt.Sprintf("d%d AS (DELETE FROM t%d RETURNING 1)", i, i))
		}

		stmts := getSQLStatements(fmt.Sprintf("WITH %s SELECT 1", strings.Join(ctes, ", ")))
		assert.Len(t, stmts, maxSQLStatements)
		assert.Equal(t, corev1.AccessLog_Entry_Info_Postgres_Statement_SELECT, stmts[0].Verb)
		assert.Equal(t, corev1.AccessLog_Entry_Info_Postgres_Statement_DELETE, stmts[1].Verb)
		assert.Equal(t, []string{"t0"}, stmts[1].Tables)
	}

	{
		var tables []string
		for i := range maxSQLStatementTables + 5 {
			tables = append(tables, fmt.Sprintf("t%d", i))
		}

		stmts := getSQLStatements(fmt.Sprintf("SELECT * FROM %s", strings.Join(tables, ", ")))
		assert.Len(t, stmts, 1)
		assert.Len(t, stmts[0].Tables, maxSQLStatementTables)
	}
}
