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
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	bootstrapv3 "github.com/envoyproxy/go-control-plane/envoy/config/bootstrap/v3"
	core "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	"github.com/envoyproxy/go-control-plane/pkg/cache/types"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/cluster/ingress/ingress/envoy/resources"
	"github.com/octelium/octelium/pkg/apiutils/ucorev1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"

	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	envoyhcm "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
)

func newTstCertificate(t *testing.T, name string, curve elliptic.Curve, edit func(crt *x509.Certificate)) *corev1.Secret {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	require.Nil(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "example.com"},
		DNSNames:     []string{"example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	if edit != nil {
		edit(template)
	}
	crt, err := x509.CreateCertificate(rand.Reader, template, template, crypto.Signer(key).Public(), key)
	require.Nil(t, err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	require.Nil(t, err)
	ret := &corev1.Secret{Metadata: &metav1.Metadata{Name: name}}
	ucorev1.ToSecret(ret).SetCertificate(
		string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: crt})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})))
	return ret
}

func TestGetCerts(t *testing.T) {
	newValid := func(name string) *corev1.Secret { return newTstCertificate(t, name, elliptic.P256(), nil) }
	newInvalid := func(name string) *corev1.Secret { return newTstCertificate(t, name, elliptic.P224(), nil) }
	first, second, renewed := newValid("first"), newValid("second"), newValid("first")
	badFirst, badSecond, badThird := newInvalid("first"), newInvalid("second"), newInvalid("third")
	empty := &corev1.Secret{Metadata: &metav1.Metadata{Name: "empty"}}

	s := newTstServer(t, nil)
	for _, tc := range []struct {
		name        string
		items, want []*corev1.Secret
	}{
		{"NoneUsable", []*corev1.Secret{badFirst, empty}, []*corev1.Secret{badFirst, empty}},
		{"Usable", []*corev1.Secret{first, second}, []*corev1.Secret{first, second}},
		{"KeepPrevious", []*corev1.Secret{badFirst, second}, []*corev1.Secret{first, second}},
		{"KeepPreviousAgain", []*corev1.Secret{badFirst, second}, []*corev1.Secret{first, second}},
		{"KeepAllPrevious", []*corev1.Secret{badFirst, badSecond}, []*corev1.Secret{first, second}},
		{"SkipNew", []*corev1.Secret{first, second, badThird, empty}, []*corev1.Secret{first, second}},
		{"Renewed", []*corev1.Secret{renewed, second}, []*corev1.Secret{renewed, second}},
		{"KeepRenewed", []*corev1.Secret{badFirst, second}, []*corev1.Secret{renewed, second}},
		{"Deleted", []*corev1.Secret{second}, []*corev1.Secret{second}},
		{"RecreatedInvalid", []*corev1.Secret{badFirst, second}, []*corev1.Secret{second}},
		{"Empty", nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := s.getCerts(tc.items)
			require.Len(t, got.items, len(tc.want))
			for i := range got.items {
				assert.Same(t, tc.want[i], got.items[i])
			}
			s.setCerts(got)
		})
	}

	t.Run("FrontProxy", func(t *testing.T) {
		s := newTstServer(t, nil)
		s.hasFrontProxy = true
		items := []*corev1.Secret{badFirst, second}
		got := s.getCerts(items)
		assert.Equal(t, items, got.items)
		s.setCerts(got)
		assert.Empty(t, s.certs)
	})
}

func TestCertificateValidationMatchesEnvoy(t *testing.T) {
	binary := os.Getenv("OCTELIUM_TEST_ENVOY_PATH")
	if binary == "" {
		var err error
		binary, err = exec.LookPath("envoy")
		if err != nil {
			t.Skip("Envoy is not installed")
		}
	}
	for _, tc := range []struct {
		name  string
		curve elliptic.Curve
		edit  func(crt *x509.Certificate)
		valid bool
	}{
		{"P256", elliptic.P256(), nil, true},
		{"P384", elliptic.P384(), nil, true},
		{"Expired", elliptic.P256(), func(crt *x509.Certificate) { crt.NotAfter = time.Now().Add(-time.Minute) }, true},
		{"NoKeyUsage", elliptic.P256(), func(crt *x509.Certificate) { crt.KeyUsage = 0 }, true},
		{"P224", elliptic.P224(), nil, false},
		{"NoDigitalSignature", elliptic.P256(), func(crt *x509.Certificate) { crt.KeyUsage = x509.KeyUsageCertSign }, false},
		{"NoNames", elliptic.P256(), func(crt *x509.Certificate) {
			crt.Subject = pkix.Name{Organization: []string{"example"}}
			crt.DNSNames = nil
		}, false},
		{"MustStaple", elliptic.P256(), func(crt *x509.Certificate) {
			crt.ExtraExtensions = []pkix.Extension{
				{Id: []int{1, 3, 6, 1, 5, 5, 7, 1, 24}, Value: []byte{0x30, 0x03, 0x02, 0x01, 0x05}},
			}
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			crt := newTstCertificate(t, "cluster", tc.curve, tc.edit)
			err := validateCert(crt)
			assert.Equal(t, tc.valid, err == nil, "%+v", err)
			req := &resources.GetListenersReq{
				Domain: "example.com", ClusterConfig: &corev1.ClusterConfig{Spec: &corev1.ClusterConfig_Spec{}},
				CertList: []*corev1.Secret{crt},
			}
			listeners, err := resources.GetListeners(t.Context(), req)
			require.Nil(t, err)
			clusters, err := resources.GetClusters("example.com", nil)
			require.Nil(t, err)
			routes, err := resources.GetRoutes(t.Context(), req)
			require.Nil(t, err)
			secrets, err := resources.GetSecrets(req)
			require.Nil(t, err)
			output, err := validateWithEnvoy(t, binary, listeners, clusters, routes, secrets)
			assert.Equal(t, tc.valid, err == nil, "%s", output)
		})
	}
}

func validateWithEnvoy(t *testing.T, binary string, listeners, clusters, routes, secrets []types.Resource) ([]byte, error) {
	t.Helper()
	cfg := &bootstrapv3.Bootstrap{
		Node:            &core.Node{Id: "octelium-ingress", Cluster: "octelium"},
		StaticResources: &bootstrapv3.Bootstrap_StaticResources{},
	}
	require.Len(t, secrets, 1)
	secret := secrets[0].(*tlsv3.Secret)
	for _, item := range listeners {
		listener := item.(*listenerv3.Listener)
		if listener.Name != "main-listener" {
			continue
		}
		chain := listener.FilterChains[0]
		var hcm envoyhcm.HttpConnectionManager
		require.Nil(t, chain.Filters[0].GetTypedConfig().UnmarshalTo(&hcm))
		hcm.RouteSpecifier = &envoyhcm.HttpConnectionManager_RouteConfig{RouteConfig: routes[0].(*routev3.RouteConfiguration)}
		require.Nil(t, chain.Filters[0].GetTypedConfig().MarshalFrom(&hcm))
		var tlsContext tlsv3.DownstreamTlsContext
		require.Nil(t, chain.TransportSocket.GetTypedConfig().UnmarshalTo(&tlsContext))
		tlsContext.CommonTlsContext.TlsCertificateSdsSecretConfigs = nil
		tlsContext.CommonTlsContext.TlsCertificates = []*tlsv3.TlsCertificate{secret.GetTlsCertificate()}
		require.Nil(t, chain.TransportSocket.GetTypedConfig().MarshalFrom(&tlsContext))
		cfg.StaticResources.Listeners = append(cfg.StaticResources.Listeners, listener)
	}
	require.Len(t, cfg.StaticResources.Listeners, 1)
	data, err := protojson.Marshal(cfg)
	require.Nil(t, err)
	file := filepath.Join(t.TempDir(), "envoy.json")
	require.Nil(t, os.WriteFile(file, data, 0600))
	return exec.CommandContext(t.Context(), binary, "--mode", "validate", "--disable-hot-restart", "-l", "error", "-c", file).CombinedOutput()
}
