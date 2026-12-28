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

package envoy

import (
	"slices"
	"strings"
	"time"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/pkg/apiutils/ucorev1"
	utils_cert "github.com/octelium/octelium/pkg/utils/cert"
	"go.uber.org/zap"
)

const maxCertExpirations = 100

type certState struct {
	unusable    int
	expirations []*certExpiration
}

type certExpiration struct {
	name      string
	expiresAt time.Time
}

func (s *Server) getCerts(items []*corev1.Secret) []*corev1.Secret {
	if s.hasFrontProxy {
		return items
	}

	certs := make(map[string]*corev1.Secret, len(items))
	ret := make([]*corev1.Secret, 0, len(items))
	state := &certState{}

	for _, crt := range items {
		name := crt.Metadata.Name

		if err := validateCert(crt); err != nil {
			state.unusable++
			crt = s.certs[name]

			zap.L().Error("The TLS certificate cannot be used",
				zap.String("name", name), zap.Bool("keepPrevious", crt != nil), zap.Error(err))
			if crt == nil {
				continue
			}
		}

		certs[name] = crt
		ret = append(ret, crt)
	}

	s.certs = certs

	state.expirations = getCertExpirations(ret)
	s.certState.Store(state)

	if len(ret) == 0 {
		return items
	}

	return ret
}

func getCertExpirations(certs []*corev1.Secret) []*certExpiration {
	ret := make([]*certExpiration, 0, len(certs))
	for _, crt := range certs {
		leaf, err := utils_cert.ParseX509LeafCertificateChainPEM(ucorev1.ToSecret(crt).GetSpecValueBytes())
		if err != nil {
			continue
		}

		ret = append(ret, &certExpiration{
			name:      strings.TrimPrefix(crt.Metadata.Name, "crt-"),
			expiresAt: leaf.NotAfter,
		})
	}

	slices.SortStableFunc(ret, func(a, b *certExpiration) int {
		return a.expiresAt.Compare(b.expiresAt)
	})

	return ret[:min(len(ret), maxCertExpirations)]
}

func validateCert(crt *corev1.Secret) error {
	chain, key, err := ucorev1.ToSecret(crt).GetCertificateChainAndKey()
	if err != nil {
		return err
	}

	return utils_cert.ValidateServerCertificate(chain, key)
}
