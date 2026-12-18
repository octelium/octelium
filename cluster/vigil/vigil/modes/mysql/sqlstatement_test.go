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
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/stretchr/testify/assert"
)

type testSQLStatement struct {
	verb     corev1.AccessLog_Entry_Info_MySQL_Statement_Verb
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
		verbSelect   = corev1.AccessLog_Entry_Info_MySQL_Statement_SELECT
		verbInsert   = corev1.AccessLog_Entry_Info_MySQL_Statement_INSERT
		verbUpdate   = corev1.AccessLog_Entry_Info_MySQL_Statement_UPDATE
		verbDelete   = corev1.AccessLog_Entry_Info_MySQL_Statement_DELETE
		verbTruncate = corev1.AccessLog_Entry_Info_MySQL_Statement_TRUNCATE
		verbDrop     = corev1.AccessLog_Entry_Info_MySQL_Statement_DROP
		verbAlter    = corev1.AccessLog_Entry_Info_MySQL_Statement_ALTER
		verbCreate   = corev1.AccessLog_Entry_Info_MySQL_Statement_CREATE
		verbGrant    = corev1.AccessLog_Entry_Info_MySQL_Statement_GRANT
		verbRevoke   = corev1.AccessLog_Entry_Info_MySQL_Statement_REVOKE
		verbReplace  = corev1.AccessLog_Entry_Info_MySQL_Statement_REPLACE
		verbLoadData = corev1.AccessLog_Entry_Info_MySQL_Statement_LOAD_DATA
		verbOther    = corev1.AccessLog_Entry_Info_MySQL_Statement_OTHER
	)

	for _, arg := range []struct {
		query    string
		expected []testSQLStatement
	}{
		{"SELECT 1", []testSQLStatement{{verb: verbSelect}}},
		{"select * from users where id = ?", []testSQLStatement{
			{verb: verbSelect, tables: []string{"users"}, hasWhere: true},
		}},
		{"SELECT * FROM a JOIN a AS b", []testSQLStatement{
			{verb: verbSelect, tables: []string{"a"}},
		}},
		{"SELECT * FROM db.t # comment", []testSQLStatement{
			{verb: verbSelect, tables: []string{"db.t"}},
		}},
		{"SELECT 1 FROM a UNION SELECT 2 FROM b WHERE true", []testSQLStatement{
			{verb: verbSelect, tables: []string{"a", "b"}},
		}},
		{"select @@version_comment limit 1", []testSQLStatement{{verb: verbSelect}}},
		{"DELETE FROM users", []testSQLStatement{
			{verb: verbDelete, tables: []string{"users"}},
		}},
		{"DELETE FROM users WHERE id IN (SELECT id FROM bad)", []testSQLStatement{
			{verb: verbDelete, tables: []string{"users", "bad"}, hasWhere: true},
		}},
		{"DELETE t1 FROM t1 JOIN t2 ON t1.id = t2.id", []testSQLStatement{
			{verb: verbDelete, tables: []string{"t1", "t2"}},
		}},
		{"DELETE a FROM t1 AS a", []testSQLStatement{
			{verb: verbDelete, tables: []string{"t1"}},
		}},
		{"UPDATE `Users` SET a = (SELECT 0 FROM b WHERE b.id = 1)", []testSQLStatement{
			{verb: verbUpdate, tables: []string{"Users", "b"}},
		}},
		{"UPDATE t SET a = 1 WHERE id = 2", []testSQLStatement{
			{verb: verbUpdate, tables: []string{"t"}, hasWhere: true},
		}},
		{"INSERT INTO a SELECT * FROM b", []testSQLStatement{
			{verb: verbInsert, tables: []string{"a", "b"}},
		}},
		{"REPLACE INTO t VALUES (1)", []testSQLStatement{
			{verb: verbReplace, tables: []string{"t"}},
		}},
		{"TRUNCATE TABLE a; DROP TABLE IF EXISTS b, db.c", []testSQLStatement{
			{verb: verbTruncate, tables: []string{"a"}},
			{verb: verbDrop, tables: []string{"b", "db.c"}},
		}},
		{"/*!50000 DROP TABLE t */", []testSQLStatement{
			{verb: verbDrop, tables: []string{"t"}},
		}},
		{"DROP DATABASE prod", []testSQLStatement{{verb: verbDrop}}},
		{"DROP USER 'u'@'%'", []testSQLStatement{{verb: verbDrop}}},
		{"DROP INDEX i ON t", []testSQLStatement{
			{verb: verbDrop, tables: []string{"t"}},
		}},
		{"DROP PROCEDURE p", []testSQLStatement{{verb: verbDrop}}},
		{"WITH x AS (SELECT * FROM t) SELECT * FROM x JOIN y", []testSQLStatement{
			{verb: verbSelect, tables: []string{"t", "y"}},
		}},
		{"LOAD DATA LOCAL INFILE 'f' INTO TABLE t", []testSQLStatement{
			{verb: verbLoadData, tables: []string{"t"}},
		}},
		{"GRANT SELECT ON db.* TO 'u'@'%'", []testSQLStatement{{verb: verbGrant}}},
		{"GRANT 'r' TO 'u'@'%'", []testSQLStatement{{verb: verbGrant}}},
		{"REVOKE ALL ON *.* FROM 'u'@'%'", []testSQLStatement{{verb: verbRevoke}}},
		{"ALTER TABLE t ADD COLUMN c INT", []testSQLStatement{
			{verb: verbAlter, tables: []string{"t"}},
		}},
		{"RENAME TABLE a TO b", []testSQLStatement{
			{verb: verbAlter, tables: []string{"a", "b"}},
		}},
		{"ALTER USER 'u'@'%' IDENTIFIED BY 'p'", []testSQLStatement{{verb: verbAlter}}},
		{"CREATE TABLE t (id INT)", []testSQLStatement{
			{verb: verbCreate, tables: []string{"t"}},
		}},
		{"CREATE USER 'u'@'%' IDENTIFIED BY 'p'", []testSQLStatement{{verb: verbCreate}}},
		{"CREATE DATABASE d", []testSQLStatement{{verb: verbCreate}}},
		{"CREATE PROCEDURE p() BEGIN DELETE FROM t; END", []testSQLStatement{
			{verb: verbCreate},
		}},
		{"SET NAMES utf8mb4", []testSQLStatement{{verb: verbOther}}},
		{"BEGIN; COMMIT", []testSQLStatement{{verb: verbOther}, {verb: verbOther}}},
		{"SHOW TABLES", []testSQLStatement{{verb: verbOther}}},
		{"SELEC 1", nil},
		{"SELECT 'unterminated", nil},
		{"", nil},
	} {
		assertSQLStatements(t, arg.query, arg.expected)
	}
}

func TestGetSQLStatementsLimits(t *testing.T) {
	{
		query := "DROP TABLE users; -- " + strings.Repeat("a", maxParsedQueryLen)
		assert.Nil(t, getSQLStatements(query))
		assert.Len(t, getSQLStatements(query[:maxParsedQueryLen]), 1)
	}

	{
		stmts := getSQLStatements(strings.Repeat("SELECT 1;", maxSQLStatements+5))
		assert.Len(t, stmts, maxSQLStatements)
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

func TestGetSQLStatementsConcurrent(t *testing.T) {
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Go(func() {
			for j := range 50 {
				table := fmt.Sprintf("t%d_%d", i, j)
				stmts := getSQLStatements(fmt.Sprintf("DELETE FROM %s WHERE id = 1", table))
				if assert.Len(t, stmts, 1) {
					assert.Equal(t, []string{table}, stmts[0].Tables)
					assert.True(t, stmts[0].HasWhere)
				}
			}
		})
	}
	wg.Wait()
}
