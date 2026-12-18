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

package vigilutils

import "strings"

const (
	commandBlanks        = " \t\n\r\v\f"
	commandSeparators    = commandBlanks + ";&|()<>"
	maxCommandProgramLen = 255
)

func GetCommandProgram(args ...string) string {
	for _, arg := range args {
		for word, rest, ok := nextCommandWord(arg); ok; word, rest, ok = nextCommandWord(rest) {
			if word == "" || isCommandAssignment(word) {
				continue
			}

			return getCommandProgramName(word)
		}
	}

	return ""
}

func nextCommandWord(arg string) (string, string, bool) {
	arg = strings.TrimLeft(arg, commandSeparators)
	if arg == "" {
		return "", "", false
	}

	var word strings.Builder
	var quote byte

	for i := 0; i < len(arg); i++ {
		ch := arg[i]

		switch {
		case quote == '\'':
			if ch == '\'' {
				quote = 0
			} else {
				word.WriteByte(ch)
			}
		case quote == '"':
			switch {
			case ch == '"':
				quote = 0
			case ch == '\\' && i+1 < len(arg) && (arg[i+1] == '"' || arg[i+1] == '\\'):
				i++
				word.WriteByte(arg[i])
			default:
				word.WriteByte(ch)
			}
		case ch == '\'' || ch == '"':
			quote = ch
		case strings.IndexByte(commandSeparators, ch) >= 0:
			return word.String(), arg[i:], true
		default:
			word.WriteByte(ch)
		}
	}

	return word.String(), "", true
}

func isCommandAssignment(word string) bool {
	name, _, ok := strings.Cut(word, "=")
	if !ok || name == "" {
		return false
	}

	for i := range len(name) {
		switch ch := name[i]; {
		case ch == '_', ch >= 'a' && ch <= 'z', ch >= 'A' && ch <= 'Z':
		case ch >= '0' && ch <= '9' && i > 0:
		default:
			return false
		}
	}

	return true
}

func getCommandProgramName(word string) string {
	if strings.Contains(word, "=") {
		return ""
	}

	word = strings.TrimRight(word, `/\`)
	if idx := strings.LastIndexAny(word, `/\`); idx >= 0 {
		word = word[idx+1:]
	}

	if idx := strings.IndexAny(word, commandBlanks); idx >= 0 {
		word = word[:idx]
	}

	if len(word) > maxCommandProgramLen {
		return ""
	}

	return word
}
