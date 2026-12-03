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

package wgutils

import (
	"context"
	"encoding/hex"
	"fmt"
	"testing"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/apis/rsc/rcorev1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/common/octeliumc"
	"github.com/octelium/octelium/pkg/utils/wgpsk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

type wgCoreC struct {
	rcorev1.ResourceServiceClient
	secrets map[string]*corev1.Secret
	err     error
}

func (c *wgCoreC) GetSecret(ctx context.Context, req *rmetav1.GetOptions, opts ...grpc.CallOption) (*corev1.Secret, error) {
	return c.secrets[req.Name], c.err
}

type wgOcteliumC struct {
	octeliumc.ClientInterface
	c *wgCoreC
}

func (c *wgOcteliumC) CoreC() rcorev1.ResourceServiceClient {
	return c.c
}

func getTestBytes(start, n int) []byte {
	ret := make([]byte, n)
	for i := range ret {
		ret[i] = byte(start + i)
	}
	return ret
}

const (
	testSessionUID = "0d1f6a2e-7b84-4c3f-a5d9-61e2c8b47f10"
	testGatewayID  = "a7k2m9qx"
)

func TestDerivePresharedKeyRoot(t *testing.T) {
	seed := getTestBytes(100, 32)
	pubKey := getTestBytes(200, 32)

	root, err := DerivePresharedKeyRoot(seed, testSessionUID, pubKey)
	require.NoError(t, err)
	assert.Equal(t, "665029261b604d95103bcccc2d8d57c4b1e116b4361bef701083ca5baf8da5b8", hex.EncodeToString(root))
	assert.Len(t, root, wgpsk.RootSize)

	{
		root2, err := DerivePresharedKeyRoot(seed, "1a2b3c4d-7b84-4c3f-a5d9-61e2c8b47f10", pubKey)
		require.NoError(t, err)
		assert.NotEqual(t, root, root2)
	}

	{
		pubKey2 := getTestBytes(201, 32)
		root2, err := DerivePresharedKeyRoot(seed, testSessionUID, pubKey2)
		require.NoError(t, err)
		assert.NotEqual(t, root, root2)
	}

	{
		root2, err := DerivePresharedKeyRoot(getTestBytes(101, 32), testSessionUID, pubKey)
		require.NoError(t, err)
		assert.NotEqual(t, root, root2)
	}

	{
		_, err := DerivePresharedKeyRoot(getTestBytes(0, 31), testSessionUID, pubKey)
		assert.Error(t, err)
		_, err = DerivePresharedKeyRoot(nil, testSessionUID, pubKey)
		assert.Error(t, err)
		_, err = DerivePresharedKeyRoot(seed, "", pubKey)
		assert.Error(t, err)
		_, err = DerivePresharedKeyRoot(seed, testSessionUID, getTestBytes(0, 31))
		assert.Error(t, err)
		_, err = DerivePresharedKeyRoot(seed, testSessionUID, nil)
		assert.Error(t, err)
	}
}

func TestGetSessionPresharedKey(t *testing.T) {
	seed := getTestBytes(100, 32)
	sess := &corev1.Session{
		Metadata: &metav1.Metadata{
			Uid: testSessionUID,
		},
		Status: &corev1.Session_Status{
			Connection: &corev1.Session_Status_Connection{
				X25519PublicKey: getTestBytes(200, 32),
			},
		},
	}

	key, err := GetSessionPresharedKey(seed, sess, testGatewayID)
	require.NoError(t, err)
	assert.Equal(t, "badfb263fccee8cabc7807c5a8fba9184c1c6ff128cbe0ec51c0ddf6818c4d69", hex.EncodeToString(key))

	root, err := DerivePresharedKeyRoot(seed, testSessionUID, sess.Status.Connection.X25519PublicKey)
	require.NoError(t, err)
	clientKey, err := wgpsk.DerivePresharedKey(root, testGatewayID)
	require.NoError(t, err)
	assert.Equal(t, clientKey, key)

	{
		_, err := GetSessionPresharedKey(seed, sess, "")
		assert.Error(t, err)
		_, err = GetSessionPresharedKey(seed, nil, testGatewayID)
		assert.Error(t, err)
		_, err = GetSessionPresharedKey(seed, &corev1.Session{
			Metadata: sess.Metadata,
			Status:   &corev1.Session_Status{},
		}, testGatewayID)
		assert.Error(t, err)
	}
}

func TestGetPresharedKeySeed(t *testing.T) {
	ctx := context.Background()

	seed := getTestBytes(0, 32)
	c := &wgCoreC{secrets: map[string]*corev1.Secret{
		PresharedKeySeedSecretName: {
			Data: &corev1.Secret_Data{
				Type: &corev1.Secret_Data_ValueBytes{
					ValueBytes: seed,
				},
			},
		},
	}}
	client := &wgOcteliumC{c: c}

	ret, err := GetPresharedKeySeed(ctx, client)
	require.NoError(t, err)
	assert.Equal(t, seed, ret)

	c.secrets[PresharedKeySeedSecretName].Data = &corev1.Secret_Data{
		Type: &corev1.Secret_Data_ValueBytes{
			ValueBytes: getTestBytes(0, 31),
		},
	}
	_, err = GetPresharedKeySeed(ctx, client)
	assert.Error(t, err)

	c.secrets[PresharedKeySeedSecretName].Data = nil
	_, err = GetPresharedKeySeed(ctx, client)
	assert.Error(t, err)

	c.err = fmt.Errorf("secret unavailable")
	_, err = GetPresharedKeySeed(ctx, client)
	assert.ErrorIs(t, err, c.err)
}
