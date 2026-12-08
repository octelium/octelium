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

package authserver

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/common/identityassertion"
	"github.com/octelium/octelium/cluster/common/tests"
	"github.com/stretchr/testify/assert"
)

func TestHandleJWKS(t *testing.T) {

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	fakeC := tst.C
	clusterCfg, err := tst.C.OcteliumC.CoreV1Utils().GetClusterConfig(ctx)
	assert.Nil(t, err)

	srv, err := initServer(ctx, fakeC.OcteliumC, clusterCfg)
	assert.Nil(t, err)

	getJWKS := func() *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		srv.handleJWKS(rec, httptest.NewRequest(http.MethodGet, identityassertion.JWKSPath, nil))
		return rec
	}

	{
		rec := getJWKS()
		assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
		assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
	}

	assert.Nil(t, identityassertion.Rotate(ctx, fakeC.OcteliumC, time.Now()))

	assert.Eventually(t, func() bool {
		return getJWKS().Code == http.StatusOK
	}, 10*time.Second, 50*time.Millisecond, "the key must be delivered by the Secret watcher")

	rec := getJWKS()
	assert.Equal(t, "application/json", rec.Header().Get("Content-Type"))
	assert.Equal(t, "public, max-age=300", rec.Header().Get("Cache-Control"))
	assert.NotContains(t, rec.Body.String(), `"d"`)

	jwks := &jose.JSONWebKeySet{}
	assert.Nil(t, json.Unmarshal(rec.Body.Bytes(), jwks))
	assert.Equal(t, 1, len(jwks.Keys))
	assert.True(t, jwks.Keys[0].IsPublic())
	assert.Equal(t, "ES384", jwks.Keys[0].Algorithm)
	assert.Equal(t, "sig", jwks.Keys[0].Use)

	signer, err := identityassertion.NewController(ctx, fakeC.OcteliumC, nil)
	assert.Nil(t, err)

	now := time.Now()
	token, err := signer.Issue(&identityassertion.IssueRequest{
		Subject:   "usr",
		Audience:  "https://svc.example.com",
		IssuedAt:  now,
		ExpiresAt: now.Add(time.Minute),
	})
	assert.Nil(t, err)

	parsed, err := jwt.ParseSigned(token, []jose.SignatureAlgorithm{jose.ES384})
	assert.Nil(t, err)
	keys := jwks.Key(parsed.Headers[0].KeyID)
	assert.Equal(t, 1, len(keys))
	claims := &jwt.Claims{}
	assert.Nil(t, parsed.Claims(keys[0].Key, claims))
	assert.Equal(t, srv.rootURL, claims.Issuer)

	secrets, err := identityassertion.ListKeySecrets(ctx, fakeC.OcteliumC)
	assert.Nil(t, err)
	_, err = fakeC.OcteliumC.CoreC().DeleteSecret(ctx, &rmetav1.DeleteOptions{Uid: secrets[0].Metadata.Uid})
	assert.Nil(t, err)

	assert.Eventually(t, func() bool {
		return getJWKS().Code == http.StatusServiceUnavailable
	}, 10*time.Second, 50*time.Millisecond, "a deleted key must be removed by the Secret watcher")
}
