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
	"crypto/hkdf"
	"crypto/sha256"

	"github.com/pkg/errors"
)

const (
	KeySize  = 32
	RootSize = 32
)

func DerivePresharedKey(root []byte, gatewayID string) ([]byte, error) {
	if len(root) != RootSize {
		return nil, errors.Errorf("Invalid WireGuard preshared key root size: %d", len(root))
	}

	if gatewayID == "" {
		return nil, errors.Errorf("Empty Gateway ID")
	}

	return hkdf.Key(sha256.New, root, nil, "octelium/wg-psk/v1/"+gatewayID, KeySize)
}
