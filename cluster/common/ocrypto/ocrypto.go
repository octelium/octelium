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

package ocrypto

import (
	"crypto/tls"
	"sync/atomic"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/pkg/apiutils/ucorev1"
	"github.com/pkg/errors"
	"go.uber.org/zap"
)

func GetTLSCertificate(sec *corev1.Secret) (*tls.Certificate, error) {

	chain, key, err := ucorev1.ToSecret(sec).GetCertificateChainAndKey()
	if err != nil {
		return nil, err
	}
	cert, err := tls.X509KeyPair(chain, key)
	if err != nil {
		return nil, err
	}
	return &cert, nil
}

type TLSCertificateManager struct {
	crt atomic.Pointer[tls.Certificate]
}

func (m *TLSCertificateManager) Set(sec *corev1.Secret) {
	if sec == nil {
		m.crt.Store(nil)
		return
	}

	crt, err := GetTLSCertificate(sec)
	if err != nil {
		zap.L().Warn("Could not parse TLS certificate. Keeping the current certificate",
			zap.String("name", sec.GetMetadata().GetName()),
			zap.String("resourceVersion", sec.GetMetadata().GetResourceVersion()),
			zap.Error(err))
		return
	}

	m.crt.Store(crt)
}

func (m *TLSCertificateManager) GetCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	crt := m.crt.Load()
	if crt == nil {
		return nil, errors.Errorf("TLS certificate is not set")
	}

	return crt, nil
}
