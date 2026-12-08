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
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/cluster/common/vutils"
	"github.com/octelium/octelium/pkg/apiutils/ucorev1"
	"github.com/octelium/octelium/pkg/apiutils/umetav1"
	utils_cert "github.com/octelium/octelium/pkg/utils/cert"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	"github.com/pkg/errors"
)

const (
	KeySecretLabel = "octelium-identity-assertion-key"
	JWKSPath       = "/.well-known/identity/jwks.json"
	DefaultHeader  = "X-Octelium-Jwt-Assertion"
	Algorithm      = jose.ES384
	TokenType      = "JWT"

	DefaultDuration = time.Minute
	MinDuration     = 10 * time.Second
	MaxDuration     = 10 * time.Minute

	MaxTokenLen = 4 * 1024

	KeyRotationInterval = 30 * 24 * time.Hour
	KeyActivationDelay  = 24 * time.Hour
	KeyRetention        = 24 * time.Hour
)

var registeredClaims = []string{"iss", "sub", "aud", "exp", "nbf", "iat", "jti"}

var reservedClaims = append([]string{"email", "groups"}, registeredClaims...)

func IsReservedClaim(name string) bool {
	for _, itm := range reservedClaims {
		if name == itm {
			return true
		}
	}

	return len(name) >= len("octelium") && strings.EqualFold(name[:len("octelium")], "octelium")
}

func GetIssuer(domain string) string {
	return fmt.Sprintf("https://%s", domain)
}

func GetAudience(svc *corev1.Service, domain string) string {
	return fmt.Sprintf("https://%s", vutils.GetServicePublicFQDN(svc, domain))
}

func GetDuration(cfg *corev1.Service_Spec_Config_HTTP_IdentityAssertion) time.Duration {
	if cfg == nil || cfg.Duration == nil {
		return DefaultDuration
	}

	return umetav1.ToDuration(cfg.Duration).ToGo()
}

func GetHeader(cfg *corev1.Service_Spec_Config_HTTP_IdentityAssertion) string {
	switch {
	case cfg.GetMode() == corev1.Service_Spec_Config_HTTP_IdentityAssertion_BEARER:
		return "Authorization"
	case cfg.GetHeader() != "":
		return cfg.GetHeader()
	default:
		return DefaultHeader
	}
}

func GetHeaderValue(cfg *corev1.Service_Spec_Config_HTTP_IdentityAssertion, token string) string {
	if cfg.GetMode() == corev1.Service_Spec_Config_HTTP_IdentityAssertion_BEARER {
		return fmt.Sprintf("Bearer %s", token)
	}

	return token
}

func IsEnabled(cfg *corev1.Service_Spec_Config) bool {
	ia := cfg.GetHttp().GetIdentityAssertion()
	return ia != nil && !ia.IsDisabled
}

func IsKeySecret(secret *corev1.Secret) bool {
	return secret != nil && secret.Metadata != nil &&
		secret.Metadata.SystemLabels[KeySecretLabel] == "true"
}

func NewKeySecret() (*corev1.Secret, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, err
	}

	privPEM, err := utils_cert.GetPrivateKeyPEM(priv)
	if err != nil {
		return nil, err
	}

	return &corev1.Secret{
		Metadata: &metav1.Metadata{
			Name: fmt.Sprintf("sys:identity-assertion-key-%s", utilrand.GetRandomStringLowercase(8)),
			SystemLabels: map[string]string{
				KeySecretLabel: "true",
				"type":         "ecdsa-p384",
			},
			IsSystem:       true,
			IsSystemHidden: true,
			IsUserHidden:   true,
		},

		Spec:   &corev1.Secret_Spec{},
		Status: &corev1.Secret_Status{},

		Data: &corev1.Secret_Data{
			Type: &corev1.Secret_Data_ValueBytes{
				ValueBytes: privPEM,
			},
		},
	}, nil
}

type key struct {
	uid       string
	kid       string
	createdAt time.Time
	publicKey *ecdsa.PublicKey
	signer    jose.Signer
}

func parseKeySecret(secret *corev1.Secret, isPublicMode bool) (*key, error) {
	if !IsKeySecret(secret) {
		return nil, errors.Errorf("Not an identity assertion key Secret")
	}

	signer, err := utils_cert.ParsePrivateKeyPEM(ucorev1.ToSecret(secret).GetValueBytes())
	if err != nil {
		return nil, err
	}

	priv, ok := signer.(*ecdsa.PrivateKey)
	if !ok || priv.Curve != elliptic.P384() {
		return nil, errors.Errorf("The identity assertion key is not an ECDSA P-384 key")
	}

	kid, err := getKeyID(&priv.PublicKey)
	if err != nil {
		return nil, err
	}

	ret := &key{
		uid:       secret.Metadata.Uid,
		kid:       kid,
		createdAt: secret.Metadata.CreatedAt.AsTime(),
		publicKey: &priv.PublicKey,
	}

	if !isPublicMode {
		ret.signer, err = jose.NewSigner(jose.SigningKey{
			Algorithm: Algorithm,
			Key: jose.JSONWebKey{
				Key:   priv,
				KeyID: kid,
			},
		}, (&jose.SignerOptions{}).WithType(TokenType))
		if err != nil {
			return nil, err
		}
	}

	return ret, nil
}

func getKeyID(pub *ecdsa.PublicKey) (string, error) {
	thumbprint, err := (&jose.JSONWebKey{Key: pub}).Thumbprint(crypto.SHA256)
	if err != nil {
		return "", err
	}

	return base64.RawURLEncoding.EncodeToString(thumbprint), nil
}

func NeedsNewKey(secrets []*corev1.Secret, now time.Time) bool {
	var newest *corev1.Secret
	for _, secret := range secrets {
		if newest == nil || secret.Metadata.CreatedAt.AsTime().After(newest.Metadata.CreatedAt.AsTime()) {
			newest = secret
		}
	}

	return newest == nil || !now.Before(newest.Metadata.CreatedAt.AsTime().Add(KeyRotationInterval))
}

func GetRetiredKeySecrets(secrets []*corev1.Secret, now time.Time) []*corev1.Secret {
	var ret []*corev1.Secret

	for _, secret := range secrets {
		createdAt := secret.Metadata.CreatedAt.AsTime()
		for _, newer := range secrets {
			newerCreatedAt := newer.Metadata.CreatedAt.AsTime()
			if newerCreatedAt.After(createdAt) &&
				!now.Before(newerCreatedAt.Add(KeyActivationDelay+KeyRetention)) &&
				isValidKeySecret(newer) {
				ret = append(ret, secret)
				break
			}
		}
	}

	return ret
}

func isValidKeySecret(secret *corev1.Secret) bool {
	_, err := parseKeySecret(secret, true)
	return err == nil
}
