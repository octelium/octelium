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

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestGetCommandProgram(t *testing.T) {
	for _, tc := range []struct {
		command []string
		program string
	}{
		{nil, ""},
		{[]string{}, ""},
		{[]string{"sh"}, "sh"},
		{[]string{"/bin/sh", "-c", "curl -H 'Authorization: Bearer s3cr3t' https://example.com"}, "sh"},
		{[]string{"/usr/bin/curl -H 'Authorization: Bearer s3cr3t' https://example.com/path"}, "curl"},
		{[]string{"TOKEN=s3cr3t", "curl", "https://example.com"}, "curl"},
		{[]string{"TOKEN=s3cr3t OTHER=s3cr3t /usr/bin/env"}, "env"},
		{[]string{"--token=s3cr3t"}, ""},
		{[]string{"TOKEN=s3cr3t"}, ""},
		{[]string{"", " \t", "ls", "-la"}, "ls"},
		{[]string{`C:\Windows\System32\cmd.exe`, "/c", "dir"}, "cmd.exe"},
		{[]string{"./run.sh"}, "run.sh"},
		{[]string{"/"}, ""},
		{[]string{"/", "ls"}, ""},

		{[]string{"ls -la /tmp"}, "ls"},
		{[]string{"\tsudo\n-u root id"}, "sudo"},
		{[]string{`sh -c "curl -u admin:s3cr3t https://example.com"`}, "sh"},
		{[]string{`TOKEN="my s3cr3t" curl -s https://example.com`}, "curl"},
		{[]string{`TOKEN='my s3cr3t' OTHER="a \" s3cr3t\\" _A1=s3cr3t /usr/bin/curl`}, "curl"},
		{[]string{`TOKEN="unterminated s3cr3t curl`}, ""},
		{[]string{"ls;cat /etc/s3cr3t"}, "ls"},
		{[]string{"(cd /tmp && ./run.sh --token s3cr3t)"}, "cd"},
		{[]string{"true&&mysql -ps3cr3t"}, "true"},
		{[]string{"cat</etc/s3cr3t"}, "cat"},
		{[]string{"echo s3cr3t|base64 -d"}, "echo"},
		{[]string{";;  & ls"}, "ls"},
		{[]string{`'/usr/bin/curl' -u admin:s3cr3t`}, "curl"},
		{[]string{`"" ls`}, "ls"},
		{[]string{`"C:\Program Files\Git\bin\bash.exe" -c id`}, "bash.exe"},
		{[]string{`"curl -u admin:s3cr3t"`}, "curl"},
		{[]string{`"curl -u admin:s3cr3t`}, "curl"},
		{[]string{`"  curl s3cr3t"`}, ""},
		{[]string{"/opt/a=b/mysql -ps3cr3t"}, ""},
		{[]string{"--token=s3cr3t ls"}, ""},
		{[]string{"A-B=s3cr3t curl"}, ""},
		{[]string{"1A=s3cr3t curl"}, ""},
		{[]string{"=s3cr3t curl"}, ""},
		{[]string{strings.Repeat("a", 255) + " s3cr3t"}, strings.Repeat("a", 255)},
		{[]string{strings.Repeat("a", 256) + " s3cr3t"}, ""},
		{[]string{"/usr/bin/" + strings.Repeat("a", 256)}, ""},
		{[]string{strings.Repeat("A", 1024) + "=s3cr3t ls"}, "ls"},
	} {
		t.Run(strings.Join(tc.command, "|"), func(t *testing.T) {
			assert.Equal(t, tc.program, GetCommandProgram(tc.command...))
		})
	}
}

func FuzzGetCommandProgram(f *testing.F) {
	f.Add("ls -la")
	f.Add(`TOKEN="my s3cr3t" /usr/bin/curl -s https://example.com`)
	f.Add(`"C:\Program Files\Git\bin\bash.exe" -c id`)
	f.Add("(cd /tmp && ./run.sh)")
	f.Add(`"unterminated \"quote`)
	f.Fuzz(func(t *testing.T, command string) {
		program := GetCommandProgram(command)
		assert.LessOrEqual(t, len(program), maxCommandProgramLen)
		assert.False(t, strings.ContainsAny(program, commandBlanks+`=/\`), "%q", program)
	})
}
