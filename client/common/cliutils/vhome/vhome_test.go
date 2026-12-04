// Copyright Octelium Labs, LLC. All rights reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package vhome

import (
	"os"
	"os/user"
	"path"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGetOcteliumHomeFromUserHome(t *testing.T) {
	{
		_, err := GetOcteliumHomeFromUserHome("")
		assert.NotNil(t, err)
	}

	{
		ret, err := GetOcteliumHomeFromUserHome("/home/usr1")
		assert.Nil(t, err)

		switch runtime.GOOS {
		case "darwin":
			assert.Equal(t, "/home/usr1/Library/Application Support/octelium", ret)
		case "windows":
			assert.Equal(t, "/home/usr1/AppData/Roaming/Octelium", ret)
		default:
			assert.Equal(t, "/home/usr1/.config/octelium", ret)
		}
	}

	if runtime.GOOS == "linux" {
		t.Setenv("XDG_CONFIG_HOME", "")
		for _, key := range []string{"SUDO_UID", "SUDO_USER", "PKEXEC_UID"} {
			t.Setenv(key, "")
		}

		usrHome, err := os.UserHomeDir()
		assert.Nil(t, err)

		octeliumHome, err := GetOcteliumHome()
		assert.Nil(t, err)

		ret, err := GetOcteliumHomeFromUserHome(usrHome)
		assert.Nil(t, err)
		assert.Equal(t, octeliumHome, ret)
	}
}

func TestGetOcteliumHome(t *testing.T) {
	t.Setenv("OCTELIUM_HOME", "custom-home")
	ret, err := GetOcteliumHome()
	require.NoError(t, err)
	assert.Equal(t, "custom-home", ret)
	t.Setenv("OCTELIUM_HOME", "mem")
	ret, err = GetOcteliumHome()
	require.NoError(t, err)
	assert.Equal(t, "mem", ret)
	t.Setenv("OCTELIUM_HOME", "")
	for _, key := range []string{"SUDO_UID", "SUDO_USER", "PKEXEC_UID"} {
		t.Setenv(key, "")
	}
	dir := t.TempDir()
	switch runtime.GOOS {
	case "windows":
		t.Setenv("AppData", dir)
	case "darwin":
		t.Setenv("HOME", dir)
		dir = path.Join(dir, "Library", "Application Support")
	default:
		t.Setenv("XDG_CONFIG_HOME", dir)
	}
	ret, err = GetOcteliumHome()
	require.NoError(t, err)
	suffix := "octelium"
	if runtime.GOOS == "windows" {
		suffix = "Octelium"
	}
	assert.Equal(t, path.Join(dir, suffix), ret)
}

func TestGetOcteliumHomeInvokingUser(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not have an invoking OS user")
	}

	t.Setenv("OCTELIUM_HOME", "")
	t.Setenv("XDG_CONFIG_HOME", "")
	for _, key := range []string{"SUDO_UID", "SUDO_USER", "PKEXEC_UID"} {
		t.Setenv(key, "")
	}

	dir := t.TempDir()
	t.Setenv("HOME", dir)

	want, err := GetOcteliumHomeFromUserHome(dir)
	require.NoError(t, err)

	if os.Getuid() != 0 {
		usr, err := user.Current()
		require.NoError(t, err)

		for _, uid := range []string{usr.Uid, "0"} {
			t.Setenv("SUDO_UID", uid)
			ret, err := GetOcteliumHome()
			require.NoError(t, err)
			assert.Equal(t, want, ret)
		}
		return
	}

	root, err := user.LookupId("0")
	require.NoError(t, err)
	rootHome, err := GetOcteliumHomeFromUserHome(root.HomeDir)
	require.NoError(t, err)

	t.Setenv("SUDO_UID", "0")
	ret, err := GetOcteliumHome()
	require.NoError(t, err)
	assert.Equal(t, rootHome, ret)

	t.Setenv("SUDO_UID", "")
	t.Setenv("PKEXEC_UID", "0")
	ret, err = GetOcteliumHome()
	require.NoError(t, err)
	assert.Equal(t, rootHome, ret)

	t.Setenv("OCTELIUM_HOME", "custom-home")
	ret, err = GetOcteliumHome()
	require.NoError(t, err)
	assert.Equal(t, "custom-home", ret)
	t.Setenv("OCTELIUM_HOME", "")

	t.Setenv("PKEXEC_UID", "octelium-invalid-user-id")
	ret, err = GetOcteliumHome()
	require.NoError(t, err)
	assert.Equal(t, want, ret)

	t.Setenv("PKEXEC_UID", "0")
	t.Setenv("HOME", root.HomeDir+"/")
	t.Setenv("XDG_CONFIG_HOME", dir)
	ret, err = GetOcteliumHome()
	require.NoError(t, err)
	if runtime.GOOS == "linux" {
		assert.Equal(t, path.Join(dir, "octelium"), ret)
	} else {
		assert.Equal(t, rootHome, ret)
	}
}

func TestGetOcteliumUserHome(t *testing.T) {
	t.Setenv("OCTELIUM_USER_HOME", "custom-user-home")
	ret, err := GetOcteliumUserHome()
	require.NoError(t, err)
	assert.Equal(t, "custom-user-home", ret)
	t.Setenv("OCTELIUM_USER_HOME", "")
	for _, key := range []string{"SUDO_UID", "SUDO_USER", "PKEXEC_UID"} {
		t.Setenv(key, "")
	}
	want, err := os.UserHomeDir()
	require.NoError(t, err)
	ret, err = GetOcteliumUserHome()
	require.NoError(t, err)
	assert.Equal(t, want, ret)
	t.Setenv("SUDO_UID", "octelium-invalid-user-id")
	ret, err = GetOcteliumUserHome()
	require.NoError(t, err)
	assert.Equal(t, want, ret)
}

func TestGetInvokingUser(t *testing.T) {
	for _, key := range []string{"SUDO_UID", "SUDO_USER", "PKEXEC_UID"} {
		t.Setenv(key, "")
	}
	usr, err := GetInvokingUser()
	require.NoError(t, err)
	assert.Nil(t, usr)

	if os.Getuid() != 0 {
		for _, key := range []string{"SUDO_UID", "SUDO_USER", "PKEXEC_UID"} {
			t.Setenv(key, "0")
		}
		usr, err = GetInvokingUser()
		require.NoError(t, err)
		assert.Nil(t, usr)
		return
	}

	root, err := user.LookupId("0")
	require.NoError(t, err)

	t.Setenv("PKEXEC_UID", "0")
	usr, err = GetInvokingUser()
	require.NoError(t, err)
	assert.Equal(t, root.Username, usr.Username)

	t.Setenv("SUDO_USER", root.Username)
	t.Setenv("PKEXEC_UID", "octelium-invalid-user-id")
	usr, err = GetInvokingUser()
	require.NoError(t, err)
	assert.Equal(t, root.Uid, usr.Uid)

	t.Setenv("SUDO_UID", "0")
	t.Setenv("SUDO_USER", "octelium-invalid-user")
	usr, err = GetInvokingUser()
	require.NoError(t, err)
	assert.Equal(t, root.Uid, usr.Uid)

	t.Setenv("SUDO_UID", "octelium-invalid-user-id")
	_, err = GetInvokingUser()
	assert.Error(t, err)
}
