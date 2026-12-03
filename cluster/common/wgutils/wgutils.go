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
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/hex"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/common/octeliumc"
	"github.com/octelium/octelium/pkg/apiutils/ucorev1"
	"github.com/octelium/octelium/pkg/utils/wgpsk"
	"github.com/pkg/errors"
)

const (
	PresharedKeySeedSecretName = "sys:wg-psk-seed"
	PresharedKeySeedSize       = 32
)

func GetPresharedKeySeed(ctx context.Context, octeliumC octeliumc.ClientInterface) ([]byte, error) {
	sec, err := octeliumC.CoreC().GetSecret(ctx, &rmetav1.GetOptions{
		Name: PresharedKeySeedSecretName,
	})
	if err != nil {
		return nil, err
	}

	ret := ucorev1.ToSecret(sec).GetValueBytes()
	if len(ret) < PresharedKeySeedSize {
		return nil, errors.Errorf("Invalid WireGuard preshared key seed size: %d", len(ret))
	}

	return ret, nil
}

func DerivePresharedKeyRoot(seed []byte, sessionUID string, x25519PublicKey []byte) ([]byte, error) {
	if len(seed) < PresharedKeySeedSize {
		return nil, errors.Errorf("Invalid WireGuard preshared key seed size: %d", len(seed))
	}

	if sessionUID == "" {
		return nil, errors.Errorf("Empty Session UID")
	}

	if len(x25519PublicKey) != 32 {
		return nil, errors.Errorf("Invalid x25519 public key size: %d", len(x25519PublicKey))
	}

	return hkdf.Key(sha256.New, seed, nil,
		"octelium/wg-psk-root/v1/"+sessionUID+"/"+hex.EncodeToString(x25519PublicKey), wgpsk.RootSize)
}

func GetSessionPresharedKey(seed []byte, sess *corev1.Session, gatewayID string) ([]byte, error) {
	if sess == nil || sess.Metadata == nil || sess.Status == nil || sess.Status.Connection == nil {
		return nil, errors.Errorf("The Session has no Connection")
	}

	root, err := DerivePresharedKeyRoot(seed, sess.Metadata.Uid, sess.Status.Connection.X25519PublicKey)
	if err != nil {
		return nil, err
	}

	return wgpsk.DerivePresharedKey(root, gatewayID)
}
