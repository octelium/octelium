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
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	sigv4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/cluster/vigil/vigil/secretman"
	"github.com/octelium/octelium/pkg/apiutils/ucorev1"
	"go.uber.org/zap"
	"golang.org/x/net/http2"
)

const (
	upstreamIdleConnTimeout     = 90 * time.Second
	upstreamMaxIdleConns        = 256
	upstreamMaxIdleConnsPerHost = 32
	upstreamDialTimeout         = 30 * time.Second
	upstreamDialKeepAlive       = 30 * time.Second
	upstreamTLSHandshakeTimeout = 10 * time.Second
	upstreamReadBufferSize      = 32 * 1024
	upstreamWriteBufferSize     = 32 * 1024
)

func newUpstreamDialer() *net.Dialer {
	return &net.Dialer{
		Timeout:   upstreamDialTimeout,
		KeepAlive: upstreamDialKeepAlive,
	}
}

func NewUpstreamTransportHTTP1(tlsCfg *tls.Config) *http.Transport {

	dialer := newUpstreamDialer()

	if tlsCfg != nil {
		tlsCfg = tlsCfg.Clone()
	}

	return &http.Transport{
		TLSClientConfig: tlsCfg,

		Proxy: http.ProxyFromEnvironment,

		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, addr)
		},

		IdleConnTimeout:       upstreamIdleConnTimeout,
		TLSHandshakeTimeout:   upstreamTLSHandshakeTimeout,
		ExpectContinueTimeout: 1 * time.Second,

		MaxIdleConns:        upstreamMaxIdleConns,
		MaxIdleConnsPerHost: upstreamMaxIdleConnsPerHost,

		MaxConnsPerHost: 0,

		ResponseHeaderTimeout: 0,

		ReadBufferSize:  upstreamReadBufferSize,
		WriteBufferSize: upstreamWriteBufferSize,
	}
}

func NewUpstreamTransportHTTP2TLS(tlsCfg *tls.Config) *http.Transport {
	ret := NewUpstreamTransportHTTP1(tlsCfg)

	ret.Protocols = new(http.Protocols)
	ret.Protocols.SetHTTP1(true)
	ret.Protocols.SetHTTP2(true)

	return ret
}

func NewUpstreamTransportH2(tlsCfg *tls.Config, isTLS bool) *http2.Transport {

	dialer := newUpstreamDialer()

	if tlsCfg != nil {
		tlsCfg = tlsCfg.Clone()
	}

	return &http2.Transport{
		TLSClientConfig: tlsCfg,
		AllowHTTP:       !isTLS,

		DialTLSContext: func(ctx context.Context, network, addr string, cfg *tls.Config) (net.Conn, error) {
			if !isTLS {
				return dialer.DialContext(ctx, network, addr)
			}

			return (&tls.Dialer{
				NetDialer: dialer,
				Config:    cfg,
			}).DialContext(ctx, network, addr)
		},

		IdleConnTimeout: upstreamIdleConnTimeout,
		ReadIdleTimeout: 0,
		PingTimeout:     0,

		StrictMaxConcurrentStreams: false,
	}
}

func IsUpstreamH2(svc *corev1.Service, svcCfg *corev1.Service_Spec_Config) bool {
	s := ucorev1.ToService(svc)

	if s.IsGRPC() {
		return true
	}

	switch s.BackendSchemeByConfig(svcCfg) {
	case "grpc", "h2c":
		return true
	default:
		return false
	}
}

func GetUpstreamScheme(scheme string, cfg *corev1.Service_Spec_Config) string {
	switch scheme {
	case "https", "http":
		return scheme
	case "ws":
		return "http"
	case "grpc", "h2c":
		return "http"
	case "wss":
		return "https"
	default:
		if cfg != nil &&
			(cfg.ClientCertificate != nil ||
				(cfg.Tls != nil && cfg.Tls.ClientCertificate != nil)) {
			return "https"
		} else {
			return "http"
		}
	}
}

func SetUpstreamAuth(ctx context.Context, req *http.Request,
	secretMan *secretman.SecretManager, authS *corev1.Service_Spec_Config_HTTP_Auth) error {
	if authS == nil {
		return nil
	}

	if authS.GetBearer() != nil &&
		authS.GetBearer().GetFromSecret() != "" {
		secret, err := secretMan.GetByName(ctx, authS.GetBearer().GetFromSecret())
		if err == nil {
			req.Header.Set("Authorization", fmt.Sprintf("Bearer %s", ucorev1.ToSecret(secret).GetValueStr()))
		} else {
			zap.L().Warn("Could not get Bearer Secret",
				zap.String("secretName", authS.GetBearer().GetFromSecret()), zap.Error(err))
			return err
		}
	} else if authS.GetBasic() != nil &&
		authS.GetBasic().GetPassword() != nil && authS.GetBasic().GetPassword().GetFromSecret() != "" {
		secret, err := secretMan.GetByName(ctx, authS.GetBasic().GetPassword().GetFromSecret())
		if err == nil {
			authVal := base64.StdEncoding.EncodeToString(
				[]byte(fmt.Sprintf("%s:%s",
					authS.GetBasic().Username, ucorev1.ToSecret(secret).GetValueStr())))
			req.Header.Set("Authorization", fmt.Sprintf("Basic %s", authVal))
		} else {
			zap.L().Warn("Could not get Basic Secret",
				zap.String("secretName", authS.GetBasic().GetPassword().GetFromSecret()), zap.Error(err))
			return err
		}
	} else if authS.GetCustom() != nil &&
		authS.GetCustom().GetValue() != nil && authS.GetCustom().GetValue().GetFromSecret() != "" {
		secret, err := secretMan.GetByName(ctx, authS.GetCustom().GetValue().GetFromSecret())
		if err == nil {
			req.Header.Set(authS.GetCustom().Header, ucorev1.ToSecret(secret).GetValueStr())
		} else {
			zap.L().Warn("Could not get Custom Auth Secret",
				zap.String("secretName", authS.GetCustom().GetValue().GetFromSecret()), zap.Error(err))
			return err
		}
	} else if authS.GetOauth2ClientCredentials() != nil &&
		authS.GetOauth2ClientCredentials().GetClientSecret() != nil &&
		authS.GetOauth2ClientCredentials().GetClientSecret().GetFromSecret() != "" {
		cc := authS.GetOauth2ClientCredentials()
		accessToken, err := secretMan.GetOAuth2CCToken(ctx, &secretman.GetOAuth2CCTokenReq{
			ClientID:   cc.ClientID,
			SecretName: cc.GetClientSecret().GetFromSecret(),
			TokenURL:   cc.TokenURL,
			Scopes:     cc.Scopes,
		})
		if err == nil {
			req.Header.Set("Authorization", fmt.Sprintf("Bearer %s", accessToken))
		} else {
			zap.L().Warn("Could not get oauth2 client credentials access token", zap.Error(err))
			return err
		}
	}

	return nil
}

func SignSigV4(req *http.Request, secretMan *secretman.SecretManager,
	cfg *corev1.Service_Spec_Config_HTTP_Auth_Sigv4, body []byte) (*http.Request, error) {
	ctx := req.Context()

	secret, err := secretMan.GetByName(ctx, cfg.GetSecretAccessKey().GetFromSecret())
	if err != nil {
		return nil, err
	}

	payloadHash := fmt.Sprintf("%x", sha256.Sum256(body))

	ret := req.Clone(ctx)
	ret.Header.Set("X-Amz-Content-Sha256", payloadHash)

	signer := sigv4.NewSigner(func(o *sigv4.SignerOptions) {
		o.DisableURIPathEscaping = cfg.Service == "s3"
	})

	if err := signer.SignHTTP(ctx,
		aws.Credentials{
			AccessKeyID:     cfg.AccessKeyID,
			SecretAccessKey: ucorev1.ToSecret(secret).GetValueStr(),
		},
		ret,
		payloadHash,
		cfg.Service,
		cfg.Region,
		time.Now()); err != nil {
		return nil, err
	}

	return ret, nil
}
