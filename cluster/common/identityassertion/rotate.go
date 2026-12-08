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

package identityassertion

import (
	"context"
	"time"

	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/common/octeliumc"
	"github.com/octelium/octelium/pkg/grpcerr"
	"go.uber.org/zap"
)

func Rotate(ctx context.Context, octeliumC octeliumc.ClientInterface, now time.Time) error {
	secrets, err := ListKeySecrets(ctx, octeliumC)
	if err != nil {
		return err
	}

	retired := GetRetiredKeySecrets(secrets, now)

	if NeedsNewKey(secrets, now) {
		secret, err := NewKeySecret()
		if err != nil {
			return err
		}

		secret, err = octeliumC.CoreC().CreateSecret(ctx, secret)
		if err != nil {
			return err
		}

		zap.L().Info("Created a new identity assertion key Secret", zap.String("name", secret.Metadata.Name))
	}

	for _, secret := range retired {
		if _, err := octeliumC.CoreC().DeleteSecret(ctx, &rmetav1.DeleteOptions{
			Uid: secret.Metadata.Uid,
		}); err != nil && !grpcerr.IsNotFound(err) {
			return err
		}

		zap.L().Info("Deleted a retired identity assertion key Secret", zap.String("name", secret.Metadata.Name))
	}

	return nil
}
