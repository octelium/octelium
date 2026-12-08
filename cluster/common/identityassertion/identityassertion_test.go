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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/common/tests"
	"github.com/octelium/octelium/cluster/common/vutils"
	"github.com/octelium/octelium/pkg/apiutils/ucorev1"
	"github.com/octelium/octelium/pkg/common/pbutils"
	utils_cert "github.com/octelium/octelium/pkg/utils/cert"
	"github.com/stretchr/testify/assert"
)

func newTestKeySecret(t testing.TB, createdAt time.Time) *corev1.Secret {
	secret, err := NewKeySecret()
	assert.Nil(t, err)
	secret.Metadata.Uid = vutils.UUIDv4()
	secret.Metadata.CreatedAt = pbutils.Timestamp(createdAt)
	return secret
}

func newTestController(t testing.TB, isPublicMode bool, secrets ...*corev1.Secret) *Controller {
	ret := &Controller{
		opts:   &Opts{IsPublicMode: isPublicMode},
		issuer: GetIssuer("example.com"),
		keys:   make(map[string]*key),
	}
	ret.setKeys(secrets, 0)
	return ret
}

func decodeSegment(t *testing.T, arg string) map[string]any {
	b, err := base64.RawURLEncoding.DecodeString(arg)
	assert.Nil(t, err)
	ret := make(map[string]any)
	assert.Nil(t, json.Unmarshal(b, &ret))
	return ret
}

func TestIssue(t *testing.T) {
	secret := newTestKeySecret(t, time.Now())
	c := newTestController(t, false, secret)

	now := time.Unix(time.Now().Unix(), 0)
	token, err := c.Issue(&IssueRequest{
		Subject:   "usr-uid",
		Audience:  "https://svc.example.com",
		IssuedAt:  now,
		ExpiresAt: now.Add(time.Minute),
		Email:     "john@example.com",
		Groups:    []string{"admins", "devs"},
		Claims: map[string]any{
			"role":     "admin",
			"tenant":   map[string]any{"id": float64(7)},
			"internal": true,
		},
	})
	assert.Nil(t, err)

	parts := strings.Split(token, ".")
	assert.Equal(t, 3, len(parts))

	header := decodeSegment(t, parts[0])
	assert.Equal(t, "ES384", header["alg"])
	assert.Equal(t, "JWT", header["typ"])

	priv, err := utils_cert.ParsePrivateKeyPEM(ucorev1.ToSecret(secret).GetValueBytes())
	assert.Nil(t, err)
	pub := &priv.(*ecdsa.PrivateKey).PublicKey
	kid, err := getKeyID(pub)
	assert.Nil(t, err)
	assert.Equal(t, kid, header["kid"])
	assert.Equal(t, 3, len(header))

	t.Run("raw signature", func(t *testing.T) {
		sig, err := base64.RawURLEncoding.DecodeString(parts[2])
		assert.Nil(t, err)
		assert.Equal(t, 96, len(sig))

		digest := sha512.Sum384([]byte(parts[0] + "." + parts[1]))
		r := new(big.Int).SetBytes(sig[:48])
		s := new(big.Int).SetBytes(sig[48:])
		assert.True(t, ecdsa.Verify(pub, digest[:], r, s))

		tampered := decodeSegment(t, parts[1])
		tampered["sub"] = "other"
		tamperedBytes, err := json.Marshal(tampered)
		assert.Nil(t, err)
		digest = sha512.Sum384([]byte(parts[0] + "." + base64.RawURLEncoding.EncodeToString(tamperedBytes)))
		assert.False(t, ecdsa.Verify(pub, digest[:], r, s))
	})

	t.Run("claims", func(t *testing.T) {
		payload := decodeSegment(t, parts[1])
		assert.Equal(t, map[string]any{
			"iss":      "https://example.com",
			"sub":      "usr-uid",
			"aud":      "https://svc.example.com",
			"iat":      float64(now.Unix()),
			"exp":      float64(now.Add(time.Minute).Unix()),
			"email":    "john@example.com",
			"groups":   []any{"admins", "devs"},
			"role":     "admin",
			"tenant":   map[string]any{"id": float64(7)},
			"internal": true,
		}, payload)
	})

	t.Run("jose verification", func(t *testing.T) {
		jwksBytes, err := c.GetJWKS()
		assert.Nil(t, err)
		jwks := &jose.JSONWebKeySet{}
		assert.Nil(t, json.Unmarshal(jwksBytes, jwks))
		keys := jwks.Key(kid)
		assert.Equal(t, 1, len(keys))

		parsed, err := jwt.ParseSigned(token, []jose.SignatureAlgorithm{jose.ES384})
		assert.Nil(t, err)

		claims := &jwt.Claims{}
		assert.Nil(t, parsed.Claims(keys[0].Key, claims))
		assert.Nil(t, claims.ValidateWithLeeway(jwt.Expected{
			Issuer:      "https://example.com",
			Subject:     "usr-uid",
			AnyAudience: jwt.Audience{"https://svc.example.com"},
			Time:        now.Add(30 * time.Second),
		}, 0))

		assert.NotNil(t, claims.ValidateWithLeeway(jwt.Expected{
			AnyAudience: jwt.Audience{"https://other.example.com"},
			Time:        now,
		}, 0))
		assert.NotNil(t, claims.ValidateWithLeeway(jwt.Expected{
			Time: now.Add(2 * time.Minute),
		}, 0))

		_, err = jwt.ParseSigned(token, []jose.SignatureAlgorithm{jose.ES256})
		assert.NotNil(t, err)

		otherKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		assert.Nil(t, err)
		assert.NotNil(t, parsed.Claims(&otherKey.PublicKey, &jwt.Claims{}))
	})

	t.Run("optional claims", func(t *testing.T) {
		token, err := c.Issue(&IssueRequest{
			Subject:   "usr-uid",
			Audience:  "https://svc.example.com",
			IssuedAt:  now,
			ExpiresAt: now.Add(time.Minute),
		})
		assert.Nil(t, err)
		payload := decodeSegment(t, strings.Split(token, ".")[1])
		assert.Equal(t, 5, len(payload))
		assert.NotContains(t, payload, "email")
		assert.NotContains(t, payload, "groups")

		token, err = c.Issue(&IssueRequest{
			Subject:   "usr-uid",
			Audience:  "https://svc.example.com",
			IssuedAt:  now,
			ExpiresAt: now.Add(time.Minute),
			Groups:    []string{},
		})
		assert.Nil(t, err)
		payload = decodeSegment(t, strings.Split(token, ".")[1])
		assert.Equal(t, []any{}, payload["groups"])
	})
}

func TestIssueInvalid(t *testing.T) {
	c := newTestController(t, false, newTestKeySecret(t, time.Now()))
	now := time.Now()

	valid := func() *IssueRequest {
		return &IssueRequest{
			Subject:   "usr-uid",
			Audience:  "https://svc.example.com",
			IssuedAt:  now,
			ExpiresAt: now.Add(time.Minute),
		}
	}

	_, err := c.Issue(valid())
	assert.Nil(t, err)

	for _, tc := range []struct {
		name string
		set  func(*IssueRequest)
	}{
		{"EmptySubject", func(r *IssueRequest) { r.Subject = "" }},
		{"EmptyAudience", func(r *IssueRequest) { r.Audience = "" }},
		{"ExpiresBeforeIssuance", func(r *IssueRequest) { r.ExpiresAt = now.Add(-time.Second) }},
		{"ExpiresAtIssuance", func(r *IssueRequest) { r.ExpiresAt = now }},
		{"ReservedIss", func(r *IssueRequest) { r.Claims = map[string]any{"iss": "https://attacker.com"} }},
		{"ReservedSub", func(r *IssueRequest) { r.Claims = map[string]any{"sub": "admin"} }},
		{"ReservedAud", func(r *IssueRequest) { r.Claims = map[string]any{"aud": "other"} }},
		{"ReservedExp", func(r *IssueRequest) { r.Claims = map[string]any{"exp": 1 << 40} }},
		{"ReservedEmail", func(r *IssueRequest) { r.Claims = map[string]any{"email": "admin@example.com"} }},
		{"ReservedGroups", func(r *IssueRequest) { r.Claims = map[string]any{"groups": []string{"admins"}} }},
		{"ReservedPrefix", func(r *IssueRequest) { r.Claims = map[string]any{"Octelium.user": "x"} }},
		{"NotJSON", func(r *IssueRequest) { r.Claims = map[string]any{"fn": func() {}} }},
		{"TooLarge", func(r *IssueRequest) { r.Claims = map[string]any{"large": strings.Repeat("a", MaxTokenLen)} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := valid()
			tc.set(req)
			token, err := c.Issue(req)
			assert.NotNil(t, err)
			assert.Empty(t, token)
		})
	}

	t.Run("public mode", func(t *testing.T) {
		c := newTestController(t, true, newTestKeySecret(t, time.Now()))
		_, err := c.Issue(valid())
		assert.NotNil(t, err)
	})

	t.Run("no keys", func(t *testing.T) {
		c := newTestController(t, false)
		_, err := c.Issue(valid())
		assert.NotNil(t, err)
	})
}

func TestGetJWKS(t *testing.T) {
	now := time.Now()
	older := newTestKeySecret(t, now.Add(-48*time.Hour))
	newer := newTestKeySecret(t, now)

	for _, isPublicMode := range []bool{true, false} {
		c := newTestController(t, isPublicMode, older, newer)

		jwksBytes, err := c.GetJWKS()
		assert.Nil(t, err)

		assert.NotContains(t, string(jwksBytes), `"d"`)
		assert.NotContains(t, string(jwksBytes), "PRIVATE")

		raw := struct {
			Keys []map[string]any `json:"keys"`
		}{}
		assert.Nil(t, json.Unmarshal(jwksBytes, &raw))
		assert.Equal(t, 2, len(raw.Keys))

		for i, secret := range []*corev1.Secret{newer, older} {
			priv, err := utils_cert.ParsePrivateKeyPEM(ucorev1.ToSecret(secret).GetValueBytes())
			assert.Nil(t, err)
			kid, err := getKeyID(&priv.(*ecdsa.PrivateKey).PublicKey)
			assert.Nil(t, err)

			itm := raw.Keys[i]
			assert.Equal(t, kid, itm["kid"])
			assert.Equal(t, "EC", itm["kty"])
			assert.Equal(t, "P-384", itm["crv"])
			assert.Equal(t, "ES384", itm["alg"])
			assert.Equal(t, "sig", itm["use"])
			assert.ElementsMatch(t, []string{"kid", "kty", "crv", "alg", "use", "x", "y"},
				func() []string {
					var ret []string
					for k := range itm {
						ret = append(ret, k)
					}
					return ret
				}())
		}
	}

	_, err := newTestController(t, true).GetJWKS()
	assert.NotNil(t, err)
}

func TestGetSigningKey(t *testing.T) {
	now := time.Now()

	kid := func(t *testing.T, c *Controller, at time.Time) string {
		k, err := c.getSigningKey(at)
		assert.Nil(t, err)
		return k.kid
	}

	getKID := func(t *testing.T, secret *corev1.Secret) string {
		k, err := parseKeySecret(secret, true)
		assert.Nil(t, err)
		return k.kid
	}

	first := newTestKeySecret(t, now)
	c := newTestController(t, false, first)
	assert.Equal(t, getKID(t, first), kid(t, c, now),
		"the only key must be used even if it has not been published long enough")

	young := newTestKeySecret(t, now.Add(time.Hour))
	c = newTestController(t, false, first, young)
	assert.Equal(t, getKID(t, first), kid(t, c, now.Add(2*time.Hour)),
		"the longest published key must be used if no key has been published long enough")

	second := newTestKeySecret(t, now.Add(30*24*time.Hour))
	c = newTestController(t, false, first, second)
	assert.Equal(t, getKID(t, first), kid(t, c, now.Add(30*24*time.Hour)),
		"the new key must not be used before it is published long enough")
	assert.Equal(t, getKID(t, first), kid(t, c, now.Add(30*24*time.Hour+KeyActivationDelay-time.Second)))
	assert.Equal(t, getKID(t, second), kid(t, c, now.Add(30*24*time.Hour+KeyActivationDelay)))

	third := newTestKeySecret(t, now.Add(60*24*time.Hour))
	c = newTestController(t, false, first, second, third)
	assert.Equal(t, getKID(t, second), kid(t, c, now.Add(60*24*time.Hour+time.Hour)))
	assert.Equal(t, getKID(t, third), kid(t, c, now.Add(61*24*time.Hour)))
}

func TestKeyRotation(t *testing.T) {
	now := time.Now()

	assert.True(t, NeedsNewKey(nil, now))

	first := newTestKeySecret(t, now)
	assert.False(t, NeedsNewKey([]*corev1.Secret{first}, now))
	assert.False(t, NeedsNewKey([]*corev1.Secret{first}, now.Add(KeyRotationInterval-time.Second)))
	assert.True(t, NeedsNewKey([]*corev1.Secret{first}, now.Add(KeyRotationInterval)))

	second := newTestKeySecret(t, now.Add(KeyRotationInterval))
	secrets := []*corev1.Secret{first, second}
	assert.False(t, NeedsNewKey(secrets, now.Add(KeyRotationInterval)))

	assert.Empty(t, GetRetiredKeySecrets([]*corev1.Secret{first}, now.Add(365*24*time.Hour)),
		"the only key must never be retired")
	assert.Empty(t, GetRetiredKeySecrets(secrets, now.Add(KeyRotationInterval)))
	assert.Empty(t, GetRetiredKeySecrets(secrets,
		now.Add(KeyRotationInterval+KeyActivationDelay+KeyRetention-time.Second)))

	retired := GetRetiredKeySecrets(secrets, now.Add(KeyRotationInterval+KeyActivationDelay+KeyRetention))
	assert.Equal(t, 1, len(retired))
	assert.Equal(t, first.Metadata.Uid, retired[0].Metadata.Uid)

	twin := newTestKeySecret(t, now)
	assert.Empty(t, GetRetiredKeySecrets([]*corev1.Secret{first, twin}, now.Add(365*24*time.Hour)),
		"keys created at the same time must not retire each other")

	invalid := newTestKeySecret(t, now.Add(KeyRotationInterval))
	invalid.Data = &corev1.Secret_Data{Type: &corev1.Secret_Data_ValueBytes{ValueBytes: []byte("invalid")}}
	assert.Empty(t, GetRetiredKeySecrets([]*corev1.Secret{first, invalid}, now.Add(365*24*time.Hour)),
		"an invalid key must never retire a valid one")

	third := newTestKeySecret(t, now.Add(2*KeyRotationInterval))
	retired = GetRetiredKeySecrets([]*corev1.Secret{first, invalid, third},
		now.Add(2*KeyRotationInterval+KeyActivationDelay+KeyRetention))
	assert.Equal(t, 2, len(retired))
	for _, secret := range retired {
		assert.NotEqual(t, third.Metadata.Uid, secret.Metadata.Uid)
	}

	assert.True(t, KeyActivationDelay+KeyRetention > MaxDuration)
}

func TestParseKeySecret(t *testing.T) {
	secret := newTestKeySecret(t, time.Now())

	k, err := parseKeySecret(secret, false)
	assert.Nil(t, err)
	assert.NotNil(t, k.signer)

	k, err = parseKeySecret(secret, true)
	assert.Nil(t, err)
	assert.Nil(t, k.signer)

	notKey := pbutils.Clone(secret).(*corev1.Secret)
	notKey.Metadata.SystemLabels = nil
	_, err = parseKeySecret(notKey, false)
	assert.NotNil(t, err)

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	assert.Nil(t, err)
	privPEM, err := utils_cert.GetPrivateKeyPEM(priv)
	assert.Nil(t, err)
	wrongCurve := pbutils.Clone(secret).(*corev1.Secret)
	wrongCurve.Data = &corev1.Secret_Data{Type: &corev1.Secret_Data_ValueBytes{ValueBytes: privPEM}}
	_, err = parseKeySecret(wrongCurve, false)
	assert.NotNil(t, err)

	invalid := pbutils.Clone(secret).(*corev1.Secret)
	invalid.Data = &corev1.Secret_Data{Type: &corev1.Secret_Data_ValueBytes{ValueBytes: []byte("invalid")}}
	_, err = parseKeySecret(invalid, false)
	assert.NotNil(t, err)

	c := newTestController(t, false, secret, invalid)
	assert.Equal(t, 1, len(c.getSortedKeys()), "an invalid key Secret must be skipped")
}

func TestIsReservedClaim(t *testing.T) {
	for _, name := range []string{"iss", "sub", "aud", "exp", "nbf", "iat", "jti", "email", "groups",
		"octelium", "Octelium", "octelium_user", "OCTELIUM.session"} {
		assert.True(t, IsReservedClaim(name), name)
	}

	for _, name := range []string{"role", "roles", "Sub", "preferred_username", "name", "octeli",
		"https://example.com/roles", "email_address"} {
		assert.False(t, IsReservedClaim(name), name)
	}
}

func TestConfigHelpers(t *testing.T) {
	assert.Equal(t, DefaultHeader, GetHeader(nil))
	assert.Equal(t, DefaultHeader, GetHeader(&corev1.Service_Spec_Config_HTTP_IdentityAssertion{}))
	assert.Equal(t, "X-App-Identity", GetHeader(&corev1.Service_Spec_Config_HTTP_IdentityAssertion{
		Header: "X-App-Identity",
	}))
	assert.Equal(t, "X-App-Identity", GetHeader(&corev1.Service_Spec_Config_HTTP_IdentityAssertion{
		Mode:   corev1.Service_Spec_Config_HTTP_IdentityAssertion_HEADER,
		Header: "X-App-Identity",
	}))
	assert.Equal(t, "Authorization", GetHeader(&corev1.Service_Spec_Config_HTTP_IdentityAssertion{
		Mode: corev1.Service_Spec_Config_HTTP_IdentityAssertion_BEARER,
	}))

	assert.Equal(t, "tkn", GetHeaderValue(&corev1.Service_Spec_Config_HTTP_IdentityAssertion{}, "tkn"))
	assert.Equal(t, "Bearer tkn", GetHeaderValue(&corev1.Service_Spec_Config_HTTP_IdentityAssertion{
		Mode: corev1.Service_Spec_Config_HTTP_IdentityAssertion_BEARER,
	}, "tkn"))

	assert.Equal(t, DefaultDuration, GetDuration(nil))
	assert.Equal(t, DefaultDuration, GetDuration(&corev1.Service_Spec_Config_HTTP_IdentityAssertion{}))
	assert.Equal(t, 3*time.Minute, GetDuration(&corev1.Service_Spec_Config_HTTP_IdentityAssertion{
		Duration: &metav1.Duration{Type: &metav1.Duration_Minutes{Minutes: 3}},
	}))

	assert.False(t, IsEnabled(nil))
	assert.False(t, IsEnabled(&corev1.Service_Spec_Config{}))
	assert.True(t, IsEnabled(&corev1.Service_Spec_Config{
		Type: &corev1.Service_Spec_Config_Http{
			Http: &corev1.Service_Spec_Config_HTTP{
				IdentityAssertion: &corev1.Service_Spec_Config_HTTP_IdentityAssertion{},
			},
		},
	}))
	assert.False(t, IsEnabled(&corev1.Service_Spec_Config{
		Type: &corev1.Service_Spec_Config_Http{
			Http: &corev1.Service_Spec_Config_HTTP{
				IdentityAssertion: &corev1.Service_Spec_Config_HTTP_IdentityAssertion{
					IsDisabled: true,
				},
			},
		},
	}))

	svc := &corev1.Service{
		Metadata: &metav1.Metadata{Name: "svc.ns"},
		Status:   &corev1.Service_Status{NamespaceRef: &metav1.ObjectReference{Name: "ns"}},
	}
	assert.Equal(t, "https://svc.ns.example.com", GetAudience(svc, "example.com"))
	svc = &corev1.Service{
		Metadata: &metav1.Metadata{Name: "svc.default"},
		Status:   &corev1.Service_Status{NamespaceRef: &metav1.ObjectReference{Name: "default"}},
	}
	assert.Equal(t, "https://svc.example.com", GetAudience(svc, "example.com"))
	assert.Equal(t, "https://example.com", GetIssuer("example.com"))
}

func TestController(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	fakeC := tst.C

	c, err := NewController(ctx, fakeC.OcteliumC, nil)
	assert.Nil(t, err)
	assert.Empty(t, c.getSortedKeys())

	cc, err := fakeC.OcteliumC.CoreV1Utils().GetClusterConfig(ctx)
	assert.Nil(t, err)
	assert.Equal(t, GetIssuer(cc.Status.Domain), c.GetIssuer())

	secrets, err := ListKeySecrets(ctx, fakeC.OcteliumC)
	assert.Nil(t, err)
	assert.Empty(t, secrets, "the controller must never create keys")

	_, err = c.Issue(&IssueRequest{
		Subject:   "usr",
		Audience:  "https://svc.example.com",
		IssuedAt:  time.Now(),
		ExpiresAt: time.Now().Add(time.Minute),
	})
	assert.NotNil(t, err)

	assert.Nil(t, Rotate(ctx, fakeC.OcteliumC, time.Now()))

	secrets, err = ListKeySecrets(ctx, fakeC.OcteliumC)
	assert.Nil(t, err)
	assert.Equal(t, 1, len(secrets))
	assert.True(t, secrets[0].Metadata.IsSystem)
	assert.True(t, secrets[0].Metadata.IsSystemHidden)
	assert.True(t, secrets[0].Metadata.IsUserHidden)

	assert.Nil(t, c.OnAdd(ctx, secrets[0]))

	pub, err := NewController(ctx, fakeC.OcteliumC, &Opts{IsPublicMode: true})
	assert.Nil(t, err)
	assert.Equal(t, 1, len(pub.getSortedKeys()))

	notKey := &corev1.Secret{
		Metadata: &metav1.Metadata{Name: "not-key", Uid: vutils.UUIDv4()},
		Data:     &corev1.Secret_Data{Type: &corev1.Secret_Data_Value{Value: "value"}},
	}
	assert.Nil(t, c.OnAdd(ctx, notKey))
	assert.Nil(t, c.OnUpdate(ctx, notKey, notKey))
	assert.Nil(t, c.OnDelete(ctx, notKey))
	assert.Equal(t, 1, len(c.getSortedKeys()))

	now := time.Now()
	token, err := c.Issue(&IssueRequest{
		Subject:   "usr",
		Audience:  "https://svc.example.com",
		IssuedAt:  now,
		ExpiresAt: now.Add(time.Minute),
	})
	assert.Nil(t, err)

	verify := func(ctl *Controller, token string) error {
		jwksBytes, err := ctl.GetJWKS()
		if err != nil {
			return err
		}
		jwks := &jose.JSONWebKeySet{}
		if err := json.Unmarshal(jwksBytes, jwks); err != nil {
			return err
		}
		parsed, err := jwt.ParseSigned(token, []jose.SignatureAlgorithm{Algorithm})
		if err != nil {
			return err
		}
		keys := jwks.Key(parsed.Headers[0].KeyID)
		if len(keys) != 1 {
			return assert.AnError
		}
		return parsed.Claims(keys[0].Key, &jwt.Claims{})
	}

	assert.Nil(t, verify(pub, token))

	newSecret, err := NewKeySecret()
	assert.Nil(t, err)
	newSecret, err = fakeC.OcteliumC.CoreC().CreateSecret(ctx, newSecret)
	assert.Nil(t, err)

	assert.Nil(t, c.OnAdd(ctx, newSecret))
	assert.Equal(t, 2, len(c.getSortedKeys()))

	newToken, err := c.Issue(&IssueRequest{
		Subject:   "usr",
		Audience:  "https://svc.example.com",
		IssuedAt:  time.Now(),
		ExpiresAt: time.Now().Add(time.Minute),
	})
	assert.Nil(t, err)
	parsed, err := jwt.ParseSigned(newToken, []jose.SignatureAlgorithm{Algorithm})
	assert.Nil(t, err)
	oldParsed, err := jwt.ParseSigned(token, []jose.SignatureAlgorithm{Algorithm})
	assert.Nil(t, err)
	assert.Equal(t, oldParsed.Headers[0].KeyID, parsed.Headers[0].KeyID,
		"a newly created key must not be used before its activation delay")

	_, err = fakeC.OcteliumC.CoreC().DeleteSecret(ctx, &rmetav1.DeleteOptions{Uid: secrets[0].Metadata.Uid})
	assert.Nil(t, err)
	assert.Nil(t, c.OnDelete(ctx, secrets[0]))
	assert.Equal(t, 1, len(c.getSortedKeys()))

	assert.Equal(t, 1, len(pub.getSortedKeys()))
	secrets, err = ListKeySecrets(ctx, fakeC.OcteliumC)
	assert.Nil(t, err)
	pub.setKeys(secrets, pub.gen)
	assert.Equal(t, 1, len(pub.getSortedKeys()), "a resync must pick up created and deleted keys")
	assert.Equal(t, newSecret.Metadata.Uid, pub.getSortedKeys()[0].uid)

	assert.NotNil(t, verify(pub, token), "a token of a deleted key must not be verifiable")

	newToken, err = c.Issue(&IssueRequest{
		Subject:   "usr",
		Audience:  "https://svc.example.com",
		IssuedAt:  time.Now(),
		ExpiresAt: time.Now().Add(time.Minute),
	})
	assert.Nil(t, err)
	assert.Nil(t, verify(pub, newToken))
}

func TestControllerResyncOrder(t *testing.T) {
	ctx := context.Background()

	first := newTestKeySecret(t, time.Now().Add(-48*time.Hour))
	c := newTestController(t, true, first)

	gen := c.gen
	second := newTestKeySecret(t, time.Now())
	assert.Nil(t, c.OnAdd(ctx, second))

	c.setKeys([]*corev1.Secret{first}, gen)
	assert.Equal(t, 2, len(c.getSortedKeys()), "a stale resync must not drop a newer key")

	gen = c.gen
	assert.Nil(t, c.OnDelete(ctx, first))

	c.setKeys([]*corev1.Secret{first, second}, gen)
	assert.Equal(t, 1, len(c.getSortedKeys()), "a stale resync must not restore a deleted key")

	c.setKeys([]*corev1.Secret{first, second}, c.gen)
	assert.Equal(t, 2, len(c.getSortedKeys()))
}

func TestRotate(t *testing.T) {
	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	fakeC := tst.C

	list := func() []*corev1.Secret {
		secrets, err := ListKeySecrets(ctx, fakeC.OcteliumC)
		assert.Nil(t, err)
		return secrets
	}

	now := time.Now()
	assert.Nil(t, Rotate(ctx, fakeC.OcteliumC, now))
	first := list()
	assert.Equal(t, 1, len(first))

	firstCreatedAt := first[0].Metadata.CreatedAt.AsTime()
	assert.Nil(t, Rotate(ctx, fakeC.OcteliumC, now))
	assert.Nil(t, Rotate(ctx, fakeC.OcteliumC, firstCreatedAt.Add(KeyRotationInterval-time.Minute)))
	assert.Equal(t, 1, len(list()))

	assert.Nil(t, Rotate(ctx, fakeC.OcteliumC, firstCreatedAt.Add(KeyRotationInterval)))
	second := list()
	assert.Equal(t, 2, len(second))

	var newest *corev1.Secret
	for _, secret := range second {
		if secret.Metadata.Uid != first[0].Metadata.Uid {
			newest = secret
		}
	}
	assert.NotNil(t, newest)

	createdAt := newest.Metadata.CreatedAt.AsTime()
	assert.Nil(t, Rotate(ctx, fakeC.OcteliumC, createdAt.Add(KeyActivationDelay+KeyRetention-time.Minute)))
	assert.Equal(t, 2, len(list()))

	assert.Nil(t, Rotate(ctx, fakeC.OcteliumC, createdAt.Add(KeyActivationDelay+KeyRetention)))
	last := list()
	assert.Equal(t, 1, len(last))
	assert.Equal(t, newest.Metadata.Uid, last[0].Metadata.Uid)

	assert.Nil(t, Rotate(ctx, fakeC.OcteliumC, createdAt.Add(KeyActivationDelay+KeyRetention+time.Hour)))
	assert.Equal(t, 1, len(list()), "the only key must never be deleted")

	invalid, err := NewKeySecret()
	assert.Nil(t, err)
	invalid.Data = &corev1.Secret_Data{Type: &corev1.Secret_Data_ValueBytes{ValueBytes: []byte("invalid")}}
	invalid, err = fakeC.OcteliumC.CoreC().CreateSecret(ctx, invalid)
	assert.Nil(t, err)

	invalidCreatedAt := invalid.Metadata.CreatedAt.AsTime()
	assert.Nil(t, Rotate(ctx, fakeC.OcteliumC, invalidCreatedAt.Add(KeyActivationDelay+KeyRetention+time.Hour)))
	assert.Equal(t, 2, len(list()), "an invalid key must never retire the only valid key")

	c, err := NewController(ctx, fakeC.OcteliumC, &Opts{IsPublicMode: true})
	assert.Nil(t, err)
	_, err = c.GetJWKS()
	assert.Nil(t, err)
}

func BenchmarkIssue(b *testing.B) {
	c := newTestController(b, false, newTestKeySecret(b, time.Now().Add(-48*time.Hour)))
	now := time.Now()
	req := &IssueRequest{
		Subject:   vutils.UUIDv4(),
		Audience:  "https://svc.example.com",
		IssuedAt:  now,
		ExpiresAt: now.Add(time.Minute),
		Email:     "john@example.com",
		Groups:    []string{"admins", "devs"},
		Claims:    map[string]any{"role": "admin"},
	}

	for b.Loop() {
		if _, err := c.Issue(req); err != nil {
			b.Fatal(err)
		}
	}
}
