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

package wgpsk

import (
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func getTestRoot() []byte {
	ret := make([]byte, RootSize)
	for i := range ret {
		ret[i] = byte(i)
	}
	return ret
}

func TestDerivePresharedKey(t *testing.T) {
	gwID := "a7k2m9qx"

	{
		key, err := DerivePresharedKey(getTestRoot(), gwID)
		require.NoError(t, err)
		assert.Equal(t, "9e7ceff553a3aaf23261463c9299e7fcb8e6792083b8bb7ff6cab102b7102af6", hex.EncodeToString(key))
	}

	{
		key1, err := DerivePresharedKey(getTestRoot(), gwID)
		require.NoError(t, err)
		key2, err := DerivePresharedKey(getTestRoot(), gwID)
		require.NoError(t, err)
		assert.Equal(t, key1, key2)
		assert.Len(t, key1, KeySize)
	}

	{
		key1, err := DerivePresharedKey(getTestRoot(), gwID)
		require.NoError(t, err)
		key2, err := DerivePresharedKey(getTestRoot(), "b4n8p1zt")
		require.NoError(t, err)
		assert.NotEqual(t, key1, key2)
	}

	{
		root := getTestRoot()
		key1, err := DerivePresharedKey(root, gwID)
		require.NoError(t, err)
		root[0] = 0xff
		key2, err := DerivePresharedKey(root, gwID)
		require.NoError(t, err)
		assert.NotEqual(t, key1, key2)
	}

	{
		for _, root := range [][]byte{nil, {}, make([]byte, RootSize-1), make([]byte, RootSize+1)} {
			_, err := DerivePresharedKey(root, gwID)
			assert.Error(t, err)
		}
	}

	{
		_, err := DerivePresharedKey(getTestRoot(), "")
		assert.Error(t, err)
	}
}
