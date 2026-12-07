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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"sync"
	"testing"
	"time"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/pkg/apiutils/ucorev1"
	"github.com/stretchr/testify/assert"
)

func genCertSecret(t *testing.T) *corev1.Secret {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	assert.Nil(t, err, "%+v", err)

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"example.com"},
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	assert.Nil(t, err, "%+v", err)

	keyDER, err := x509.MarshalECPrivateKey(priv)
	assert.Nil(t, err, "%+v", err)

	ret := &corev1.Secret{
		Metadata: &metav1.Metadata{Name: "crt-ns-default"},
		Spec:     &corev1.Secret_Spec{},
		Status:   &corev1.Secret_Status{},
	}

	ucorev1.ToSecret(ret).SetCertificate(
		string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})),
	)

	return ret
}

func TestGetTLSCertificate(t *testing.T) {

	for _, sec := range []*corev1.Secret{
		nil,
		{},
		{Metadata: &metav1.Metadata{Name: "crt-ns-default"}},
		{
			Metadata: &metav1.Metadata{Name: "crt-ns-default"},
			Spec:     &corev1.Secret_Spec{},
		},
	} {
		crt, err := GetTLSCertificate(sec)
		assert.NotNil(t, err)
		assert.Nil(t, crt)
	}

	{
		crt, err := GetTLSCertificate(genCertSecret(t))
		assert.Nil(t, err, "%+v", err)
		assert.NotNil(t, crt)
	}
}

func TestGetTLSCertificateInvalidKeys(t *testing.T) {
	sec := genCertSecret(t)
	other := genCertSecret(t)
	chain, key, err := ucorev1.ToSecret(sec).GetCertificateChainAndKey()
	assert.Nil(t, err)
	_, otherKey, err := ucorev1.ToSecret(other).GetCertificateChainAndKey()
	assert.Nil(t, err)
	for _, tc := range []struct {
		chain string
		key   string
	}{
		{string(chain), string(otherKey)}, {"invalid", string(key)}, {string(chain), "invalid"},
	} {
		ucorev1.ToSecret(sec).SetCertificate(tc.chain, tc.key)
		cert, err := GetTLSCertificate(sec)
		assert.NotNil(t, err)
		assert.Nil(t, cert)
	}
}

func getInvalidCertSecrets(t *testing.T) []*corev1.Secret {
	sec := genCertSecret(t)
	chain, key, err := ucorev1.ToSecret(sec).GetCertificateChainAndKey()
	assert.Nil(t, err)
	_, otherKey, err := ucorev1.ToSecret(genCertSecret(t)).GetCertificateChainAndKey()
	assert.Nil(t, err)

	ret := []*corev1.Secret{
		{},
		{Metadata: &metav1.Metadata{Name: "crt-ns-default"}},
	}
	for _, tc := range []struct {
		chain string
		key   string
	}{
		{string(chain), string(otherKey)}, {"invalid", string(key)}, {string(chain), "invalid"},
	} {
		invalid := &corev1.Secret{
			Metadata: &metav1.Metadata{Name: "crt-ns-default"},
		}
		ucorev1.ToSecret(invalid).SetCertificate(tc.chain, tc.key)
		ret = append(ret, invalid)
	}

	return ret
}

func TestTLSCertificateManager(t *testing.T) {
	chi := &tls.ClientHelloInfo{}
	m := &TLSCertificateManager{}

	crt, err := m.GetCertificate(chi)
	assert.NotNil(t, err)
	assert.Nil(t, crt)

	for _, invalid := range getInvalidCertSecrets(t) {
		m.Set(invalid)
		crt, err := m.GetCertificate(chi)
		assert.NotNil(t, err)
		assert.Nil(t, crt)
	}

	secA := genCertSecret(t)
	m.Set(secA)
	crtA, err := m.GetCertificate(chi)
	assert.Nil(t, err, "%+v", err)
	expected, err := GetTLSCertificate(secA)
	assert.Nil(t, err, "%+v", err)
	assert.Equal(t, expected.Certificate, crtA.Certificate)
	assert.True(t, expected.PrivateKey.(*ecdsa.PrivateKey).Equal(crtA.PrivateKey))

	for range 3 {
		crt, err := m.GetCertificate(chi)
		assert.Nil(t, err)
		assert.Same(t, crtA, crt)
	}

	for _, invalid := range getInvalidCertSecrets(t) {
		m.Set(invalid)
		crt, err := m.GetCertificate(chi)
		assert.Nil(t, err, "%+v", err)
		assert.Same(t, crtA, crt)
	}

	m.Set(secA)
	crt, err = m.GetCertificate(chi)
	assert.Nil(t, err)
	assert.NotSame(t, crtA, crt)
	assert.Equal(t, crtA.Certificate, crt.Certificate)

	secB := genCertSecret(t)
	m.Set(secB)
	crtB, err := m.GetCertificate(chi)
	assert.Nil(t, err)
	expected, err = GetTLSCertificate(secB)
	assert.Nil(t, err)
	assert.Equal(t, expected.Certificate, crtB.Certificate)
	assert.NotEqual(t, crtA.Certificate, crtB.Certificate)

	m.Set(nil)
	crt, err = m.GetCertificate(chi)
	assert.NotNil(t, err)
	assert.Nil(t, crt)

	m.Set(&corev1.Secret{})
	crt, err = m.GetCertificate(chi)
	assert.NotNil(t, err)
	assert.Nil(t, crt)
}

func TestTLSCertificateManagerHandshake(t *testing.T) {
	m := &TLSCertificateManager{}

	lis, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: m.GetCertificate,
	})
	assert.Nil(t, err, "%+v", err)
	t.Cleanup(func() {
		lis.Close()
	})

	go func() {
		for {
			c, err := lis.Accept()
			if err != nil {
				return
			}
			go func() {
				c.(*tls.Conn).Handshake()
				c.Close()
			}()
		}
	}()

	secA := genCertSecret(t)
	secB := genCertSecret(t)
	crtA, err := GetTLSCertificate(secA)
	assert.Nil(t, err)
	crtB, err := GetTLSCertificate(secB)
	assert.Nil(t, err)

	roots := x509.NewCertPool()
	roots.AddCert(crtA.Leaf)
	roots.AddCert(crtB.Leaf)

	doHandshake := func(maxVersion uint16) ([]byte, error) {
		c, err := tls.Dial("tcp", lis.Addr().String(), &tls.Config{
			RootCAs:    roots,
			ServerName: "example.com",
			MinVersion: tls.VersionTLS12,
			MaxVersion: maxVersion,
		})
		if err != nil {
			return nil, err
		}
		defer c.Close()

		return c.ConnectionState().PeerCertificates[0].Raw, nil
	}

	for _, maxVersion := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		m.Set(nil)
		_, err = doHandshake(maxVersion)
		assert.ErrorContains(t, err, "internal error")

		m.Set(secA)
		raw, err := doHandshake(maxVersion)
		assert.Nil(t, err, "%+v", err)
		assert.Equal(t, crtA.Certificate[0], raw)

		m.Set(secB)
		raw, err = doHandshake(maxVersion)
		assert.Nil(t, err, "%+v", err)
		assert.Equal(t, crtB.Certificate[0], raw)

		for _, invalid := range getInvalidCertSecrets(t) {
			m.Set(invalid)
			raw, err = doHandshake(maxVersion)
			assert.Nil(t, err, "%+v", err)
			assert.Equal(t, crtB.Certificate[0], raw)
		}

		m.Set(nil)
		_, err = doHandshake(maxVersion)
		assert.ErrorContains(t, err, "internal error")
	}
}

func TestTLSCertificateManagerConcurrent(t *testing.T) {
	m := &TLSCertificateManager{}
	secrets := []*corev1.Secret{genCertSecret(t), genCertSecret(t), nil, {}}

	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			for j := range 50 {
				m.Set(secrets[(i+j)%len(secrets)])
			}
		})
		wg.Go(func() {
			for range 200 {
				crt, err := m.GetCertificate(&tls.ClientHelloInfo{})
				if err == nil {
					assert.NotEmpty(t, crt.Certificate)
				} else {
					assert.Nil(t, crt)
				}
			}
		})
	}
	wg.Wait()
}

func TestTLSCertificateManagerGetCertificateAllocs(t *testing.T) {
	m := &TLSCertificateManager{}
	m.Set(genCertSecret(t))
	chi := &tls.ClientHelloInfo{}

	assert.Equal(t, float64(0), testing.AllocsPerRun(100, func() {
		m.GetCertificate(chi)
	}))
}
