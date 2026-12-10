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

package httputils

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/apis/rsc/rcorev1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/common/grpcutils"
	"github.com/octelium/octelium/cluster/common/octeliumc"
	"github.com/octelium/octelium/cluster/vigil/vigil/secretman"
	"github.com/octelium/octelium/cluster/vigil/vigil/vcache"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

type tstCoreClient struct {
	rcorev1.ResourceServiceClient
	secrets map[string]*corev1.Secret
}

func (c *tstCoreClient) GetSecret(ctx context.Context,
	req *rmetav1.GetOptions, opts ...grpc.CallOption) (*corev1.Secret, error) {
	if secret, ok := c.secrets[req.Name]; ok {
		return secret, nil
	}

	return nil, grpcutils.NotFound("Secret not found: %s", req.Name)
}

type tstClient struct {
	octeliumc.ClientInterface
	core rcorev1.ResourceServiceClient
}

func (c *tstClient) CoreC() rcorev1.ResourceServiceClient {
	return c.core
}

func newTstSecretMan(t *testing.T, secrets map[string]string) *secretman.SecretManager {
	secretMap := make(map[string]*corev1.Secret)
	for name, value := range secrets {
		secretMap[name] = &corev1.Secret{
			Metadata: &metav1.Metadata{Name: name, ResourceVersion: "1"},
			Data:     &corev1.Secret_Data{Type: &corev1.Secret_Data_Value{Value: value}},
		}
	}

	cache, err := vcache.NewCache(t.Context())
	require.Nil(t, err)

	ret, err := secretman.New(t.Context(), &tstClient{
		core: &tstCoreClient{secrets: secretMap},
	}, cache)
	require.Nil(t, err)

	return ret
}

func TestGetUpstreamScheme(t *testing.T) {
	clientCert := &corev1.Service_Spec_Config_ClientCertificate{
		Type: &corev1.Service_Spec_Config_ClientCertificate_FromSecret{FromSecret: "crt"},
	}

	for _, tc := range []struct {
		scheme string
		cfg    *corev1.Service_Spec_Config
		want   string
	}{
		{scheme: "http", want: "http"},
		{scheme: "https", want: "https"},
		{scheme: "ws", want: "http"},
		{scheme: "wss", want: "https"},
		{scheme: "grpc", want: "http"},
		{scheme: "h2c", want: "http"},
		{scheme: "tcp", want: "http"},
		{scheme: "", want: "http"},
		{scheme: "tcp", cfg: &corev1.Service_Spec_Config{}, want: "http"},
		{scheme: "tcp", cfg: &corev1.Service_Spec_Config{ClientCertificate: clientCert}, want: "https"},
		{scheme: "tcp", cfg: &corev1.Service_Spec_Config{
			Tls: &corev1.Service_Spec_Config_TLS{ClientCertificate: &corev1.Service_Spec_Config_TLS_ClientCertificate{
				Type: &corev1.Service_Spec_Config_TLS_ClientCertificate_FromSecret{FromSecret: "crt"},
			}},
		}, want: "https"},
		{scheme: "http", cfg: &corev1.Service_Spec_Config{ClientCertificate: clientCert}, want: "http"},
	} {
		assert.Equal(t, tc.want, GetUpstreamScheme(tc.scheme, tc.cfg), "%s %v", tc.scheme, tc.cfg)
	}
}

func TestIsUpstreamH2(t *testing.T) {
	newSvc := func(mode corev1.Service_Spec_Mode, url string) *corev1.Service {
		return &corev1.Service{
			Spec: &corev1.Service_Spec{
				Mode: mode,
				Config: &corev1.Service_Spec_Config{
					Upstream: &corev1.Service_Spec_Config_Upstream{
						Type: &corev1.Service_Spec_Config_Upstream_Url{Url: url},
					},
				},
			},
		}
	}

	for _, tc := range []struct {
		mode corev1.Service_Spec_Mode
		url  string
		want bool
	}{
		{mode: corev1.Service_Spec_HTTP, url: "https://example.com", want: false},
		{mode: corev1.Service_Spec_HTTP, url: "http://example.com", want: false},
		{mode: corev1.Service_Spec_HTTP, url: "h2c://example.com", want: true},
		{mode: corev1.Service_Spec_HTTP, url: "grpc://example.com", want: true},
		{mode: corev1.Service_Spec_GRPC, url: "https://example.com", want: true},
		{mode: corev1.Service_Spec_LLM, url: "https://example.com", want: false},
	} {
		svc := newSvc(tc.mode, tc.url)
		assert.Equal(t, tc.want, IsUpstreamH2(svc, svc.Spec.Config), "%s %s", tc.mode, tc.url)
	}
}

func TestSetUpstreamAuth(t *testing.T) {
	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		user, pass, _ := r.BasicAuth()
		if user != "client" || pass != "cc-secret" || r.Form.Get("grant_type") != "client_credentials" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"access_token":"cc-token","token_type":"bearer","expires_in":3600}`))
	}))
	t.Cleanup(tokenSrv.Close)

	secretMan := newTstSecretMan(t, map[string]string{
		"bearer": "bearer-token",
		"basic":  "basic-password",
		"custom": "custom-value",
		"cc":     "cc-secret",
	})

	newReq := func() *http.Request {
		return httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://example.com/health", nil)
	}

	{
		req := newReq()
		require.Nil(t, SetUpstreamAuth(t.Context(), req, secretMan, nil))
		assert.Empty(t, req.Header.Get("Authorization"))

		require.Nil(t, SetUpstreamAuth(t.Context(), req, secretMan, &corev1.Service_Spec_Config_HTTP_Auth{}))
		assert.Empty(t, req.Header.Get("Authorization"))
	}

	{
		req := newReq()
		err := SetUpstreamAuth(t.Context(), req, secretMan, &corev1.Service_Spec_Config_HTTP_Auth{
			Type: &corev1.Service_Spec_Config_HTTP_Auth_Bearer_{
				Bearer: &corev1.Service_Spec_Config_HTTP_Auth_Bearer{
					Type: &corev1.Service_Spec_Config_HTTP_Auth_Bearer_FromSecret{FromSecret: "bearer"},
				},
			},
		})
		require.Nil(t, err)
		assert.Equal(t, "Bearer bearer-token", req.Header.Get("Authorization"))
	}

	{
		req := newReq()
		err := SetUpstreamAuth(t.Context(), req, secretMan, &corev1.Service_Spec_Config_HTTP_Auth{
			Type: &corev1.Service_Spec_Config_HTTP_Auth_Basic_{
				Basic: &corev1.Service_Spec_Config_HTTP_Auth_Basic{
					Username: "user",
					Password: &corev1.Service_Spec_Config_HTTP_Auth_Basic_Password{
						Type: &corev1.Service_Spec_Config_HTTP_Auth_Basic_Password_FromSecret{FromSecret: "basic"},
					},
				},
			},
		})
		require.Nil(t, err)
		assert.Equal(t, "Basic "+base64.StdEncoding.EncodeToString([]byte("user:basic-password")),
			req.Header.Get("Authorization"))
	}

	{
		req := newReq()
		err := SetUpstreamAuth(t.Context(), req, secretMan, &corev1.Service_Spec_Config_HTTP_Auth{
			Type: &corev1.Service_Spec_Config_HTTP_Auth_Custom_{
				Custom: &corev1.Service_Spec_Config_HTTP_Auth_Custom{
					Header: "X-Api-Key",
					Value: &corev1.Service_Spec_Config_HTTP_Auth_Custom_Value{
						Type: &corev1.Service_Spec_Config_HTTP_Auth_Custom_Value_FromSecret{FromSecret: "custom"},
					},
				},
			},
		})
		require.Nil(t, err)
		assert.Equal(t, "custom-value", req.Header.Get("X-Api-Key"))
		assert.Empty(t, req.Header.Get("Authorization"))
	}

	{
		req := newReq()
		err := SetUpstreamAuth(t.Context(), req, secretMan, &corev1.Service_Spec_Config_HTTP_Auth{
			Type: &corev1.Service_Spec_Config_HTTP_Auth_Oauth2ClientCredentials{
				Oauth2ClientCredentials: &corev1.Service_Spec_Config_HTTP_Auth_OAuth2ClientCredentials{
					ClientID: "client",
					TokenURL: tokenSrv.URL,
					ClientSecret: &corev1.Service_Spec_Config_HTTP_Auth_OAuth2ClientCredentials_ClientSecret{
						Type: &corev1.Service_Spec_Config_HTTP_Auth_OAuth2ClientCredentials_ClientSecret_FromSecret{
							FromSecret: "cc",
						},
					},
				},
			},
		})
		require.Nil(t, err)
		assert.Equal(t, "Bearer cc-token", req.Header.Get("Authorization"))
	}

	{
		req := newReq()
		err := SetUpstreamAuth(t.Context(), req, secretMan, &corev1.Service_Spec_Config_HTTP_Auth{
			Type: &corev1.Service_Spec_Config_HTTP_Auth_Bearer_{
				Bearer: &corev1.Service_Spec_Config_HTTP_Auth_Bearer{
					Type: &corev1.Service_Spec_Config_HTTP_Auth_Bearer_FromSecret{FromSecret: "missing"},
				},
			},
		})
		assert.NotNil(t, err)
		assert.Empty(t, req.Header.Get("Authorization"))
	}
}

func TestSignSigV4(t *testing.T) {
	secretMan := newTstSecretMan(t, map[string]string{
		"aws": "aws-secret",
	})

	cfg := &corev1.Service_Spec_Config_HTTP_Auth_Sigv4{
		AccessKeyID: "AKIDEXAMPLE",
		Service:     "bedrock",
		Region:      "us-east-1",
		SecretAccessKey: &corev1.Service_Spec_Config_HTTP_Auth_Sigv4_SecretAccessKey{
			Type: &corev1.Service_Spec_Config_HTTP_Auth_Sigv4_SecretAccessKey_FromSecret{FromSecret: "aws"},
		},
	}

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://example.com/health", nil)

	got, err := SignSigV4(req, secretMan, cfg, nil)
	require.Nil(t, err)
	assert.Empty(t, req.Header.Get("Authorization"))
	assert.Contains(t, got.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/")
	assert.Contains(t, got.Header.Get("Authorization"), "/us-east-1/bedrock/aws4_request")
	assert.Equal(t, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		got.Header.Get("X-Amz-Content-Sha256"))
	assert.NotEmpty(t, got.Header.Get("X-Amz-Date"))

	cfg.SecretAccessKey.Type = &corev1.Service_Spec_Config_HTTP_Auth_Sigv4_SecretAccessKey_FromSecret{FromSecret: "missing"}
	_, err = SignSigV4(req, secretMan, cfg, nil)
	assert.NotNil(t, err)
}

func TestNewUpstreamTransportHTTP2TLS(t *testing.T) {
	newSrv := func(isHTTP2 bool) *httptest.Server {
		ret := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte(r.Proto))
		}))
		ret.EnableHTTP2 = isHTTP2
		ret.StartTLS()
		t.Cleanup(ret.Close)
		return ret
	}

	for _, isHTTP2 := range []bool{true, false} {
		srv := newSrv(isHTTP2)

		tlsCfg := srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
		tlsCfg.NextProtos = nil

		rt := NewUpstreamTransportHTTP2TLS(tlsCfg)
		assert.True(t, rt.Protocols.HTTP1())
		assert.True(t, rt.Protocols.HTTP2())
		assert.False(t, rt.Protocols.UnencryptedHTTP2())
		assert.Equal(t, upstreamIdleConnTimeout, rt.IdleConnTimeout)
		assert.Nil(t, rt.HTTP2)

		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, nil)
		req.RequestURI = ""
		resp, err := rt.RoundTrip(req)
		require.Nil(t, err)
		resp.Body.Close()
		if isHTTP2 {
			assert.Equal(t, 2, resp.ProtoMajor)
		} else {
			assert.Equal(t, 1, resp.ProtoMajor)
		}

		rt.CloseIdleConnections()
		assert.Empty(t, tlsCfg.NextProtos)
	}
}
