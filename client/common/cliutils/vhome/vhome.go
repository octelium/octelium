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

	"github.com/pkg/errors"
)

func GetOcteliumHome() (string, error) {
	if ret := os.Getenv("OCTELIUM_HOME"); ret != "" {
		return ret, nil
	}

	if usr, err := GetInvokingUser(); err == nil && usr != nil && usr.HomeDir != "" &&
		path.Clean(usr.HomeDir) != path.Clean(os.Getenv("HOME")) {
		return GetOcteliumHomeFromUserHome(usr.HomeDir)
	}

	homeDir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}

	suffix := func() string {
		if runtime.GOOS == "windows" {
			return "Octelium"
		} else {
			return "octelium"
		}
	}()

	return path.Join(homeDir, suffix), nil
}

func GetOcteliumHomeFromUserHome(userHome string) (string, error) {
	if userHome == "" {
		return "", errors.Errorf("The User home directory is not set")
	}

	switch runtime.GOOS {
	case "windows":
		return path.Join(userHome, "AppData", "Roaming", "Octelium"), nil
	case "darwin":
		return path.Join(userHome, "Library", "Application Support", "octelium"), nil
	default:
		return path.Join(userHome, ".config", "octelium"), nil
	}
}

func GetOcteliumUserHome() (string, error) {
	if ret := os.Getenv("OCTELIUM_USER_HOME"); ret != "" {
		return ret, nil
	}

	if os.Getuid() != 0 {
		return os.UserHomeDir()
	}

	if usr, err := GetInvokingUser(); err == nil && usr != nil {
		return usr.HomeDir, nil
	}

	return os.UserHomeDir()
}

func GetInvokingUser() (*user.User, error) {
	if os.Getuid() != 0 {
		return nil, nil
	}

	if uid := os.Getenv("SUDO_UID"); uid != "" {
		return user.LookupId(uid)
	}
	if u := os.Getenv("SUDO_USER"); u != "" {
		return user.Lookup(u)
	}
	if uid := os.Getenv("PKEXEC_UID"); uid != "" {
		return user.LookupId(uid)
	}

	return nil, nil
}
