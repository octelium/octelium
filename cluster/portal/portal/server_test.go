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

package portal

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/PuerkitoBio/goquery"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/stretchr/testify/assert"
)

func TestRenderIndex(t *testing.T) {
	ctx := context.Background()

	clusterCfg := &corev1.ClusterConfig{
		Status: &corev1.ClusterConfig_Status{
			Domain: "example.com",
		},
	}

	srv, err := initServer(ctx, nil, clusterCfg)
	assert.Nil(t, err)

	req := httptest.NewRequest("GET", "http://localhost/", nil)
	w := httptest.NewRecorder()
	srv.handleIndex(w, req)
	resp := w.Result()
	defer resp.Body.Close()
	blob, err := io.ReadAll(resp.Body)
	assert.Nil(t, err)

	assert.True(t, strings.Contains(resp.Header.Get("Content-Security-Policy"), "frame-src"))

	assert.Equal(t, resp.StatusCode, http.StatusOK)
	assert.Empty(t, resp.Cookies())

	doc, err := goquery.NewDocumentFromReader(strings.NewReader(string(blob)))
	assert.Nil(t, err)
	script := doc.Find("script").FilterFunction(func(_ int, sel *goquery.Selection) bool {
		return strings.Contains(sel.Text(), "window.__OCTELIUM_GLOBALS__")
	})
	assert.Equal(t, 1, script.Length())

	nonce := script.AttrOr("nonce", "")
	assert.NotEmpty(t, nonce)
	assert.Contains(t, resp.Header.Get("Content-Security-Policy"), "'nonce-"+nonce+"'")
	_, globalsJSON, found := strings.Cut(script.Text(), " = ")
	assert.True(t, found)
	var globals templateGlobals
	assert.Nil(t, json.Unmarshal([]byte(globalsJSON), &globals))
	assert.Equal(t, clusterCfg.Status.Domain, globals.Cluster.Domain)
}

func TestRenderIndexSecurityHeaders(t *testing.T) {
	srv, err := initServer(context.Background(), nil, &corev1.ClusterConfig{
		Status: &corev1.ClusterConfig_Status{Domain: "example.com"},
	})
	assert.Nil(t, err)

	nonces := make(map[string]bool)
	for range 3 {
		w := httptest.NewRecorder()
		srv.renderIndex(w)
		assert.Equal(t, http.StatusOK, w.Code)
		assert.Equal(t, "no-store", w.Header().Get("Cache-Control"))
		assert.Equal(t, "text/html; charset=utf-8", w.Header().Get("Content-Type"))
		assert.Equal(t, "DENY", w.Header().Get("X-Frame-Options"))
		assert.Equal(t, "nosniff", w.Header().Get("X-Content-Type-Options"))
		assert.Equal(t, "strict-origin-when-cross-origin", w.Header().Get("Referrer-Policy"))
		assert.Equal(t, "camera=(), microphone=(), geolocation=(), payment=()",
			w.Header().Get("Permissions-Policy"))

		doc, err := goquery.NewDocumentFromReader(w.Body)
		assert.Nil(t, err)
		script := doc.Find("script").FilterFunction(func(_ int, sel *goquery.Selection) bool {
			return strings.Contains(sel.Text(), "window.__OCTELIUM_GLOBALS__")
		})
		assert.Equal(t, 1, script.Length())
		nonce := script.AttrOr("nonce", "")
		assert.NotEmpty(t, nonce)
		assert.False(t, nonces[nonce])
		nonces[nonce] = true
		doc.Find("script[src], link[rel=modulepreload]").Each(func(_ int, sel *goquery.Selection) {
			assert.Equal(t, nonce, sel.AttrOr("nonce", ""))
		})
		csp := w.Header().Get("Content-Security-Policy")
		for _, directive := range []string{
			"default-src 'none'", "script-src 'self' 'nonce-" + nonce + "'",
			"connect-src 'self' https://octelium-api.example.com https://api.github.com",
			"frame-ancestors 'none'", "object-src 'none'", "base-uri 'none'", "form-action 'self'",
		} {
			assert.Contains(t, csp, directive)
		}
	}
}

func TestRenderIndexGlobalsUpdate(t *testing.T) {
	index, err := fsWeb.ReadFile("web/index.html")
	assert.Nil(t, err)
	tmpl, err := goquery.NewDocumentFromReader(strings.NewReader(string(index)))
	assert.Nil(t, err)
	cfg := &corev1.ClusterConfig{
		Status: &corev1.ClusterConfig_Status{Domain: "example.com"},
	}
	srv, err := initServer(context.Background(), nil, cfg)
	assert.Nil(t, err)

	for _, domain := range []string{"example.com", "changed.example.com", `</script><script>alert("test")</script>&`} {
		cfg.Status.Domain = domain
		srv.setTemplateGlobals(cfg)
		w := httptest.NewRecorder()
		srv.renderIndex(w)
		assert.Equal(t, http.StatusOK, w.Code)

		doc, err := goquery.NewDocumentFromReader(w.Body)
		assert.Nil(t, err)
		assert.Equal(t, tmpl.Find("script").Length()+1, doc.Find("script").Length())
		script := doc.Find("script").FilterFunction(func(_ int, sel *goquery.Selection) bool {
			return strings.Contains(sel.Text(), "window.__OCTELIUM_GLOBALS__")
		})
		assert.Equal(t, 1, script.Length())
		_, globalsJSON, found := strings.Cut(script.Text(), " = ")
		assert.True(t, found)
		var globals templateGlobals
		assert.Nil(t, json.Unmarshal([]byte(globalsJSON), &globals))
		assert.Equal(t, domain, globals.Cluster.Domain)
	}
}

func TestMuxRoutes(t *testing.T) {
	srv, err := initServer(context.Background(), nil, &corev1.ClusterConfig{
		Status: &corev1.ClusterConfig_Status{Domain: "example.com"},
	})
	assert.Nil(t, err)
	mux := srv.getMux()

	for _, path := range []string{"/", "/services/default?search=ssh", "/settings/devices"} {
		t.Run(path, func(t *testing.T) {
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
			assert.Equal(t, http.StatusOK, w.Code)
			assert.Contains(t, w.Body.String(), "window.__OCTELIUM_GLOBALS__")
			assert.Equal(t, "no-store", w.Header().Get("Cache-Control"))
		})
	}

	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions} {
		t.Run(method, func(t *testing.T) {
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, httptest.NewRequest(method, "/services/default", nil))
			assert.Equal(t, http.StatusMethodNotAllowed, w.Code)
			assert.NotContains(t, w.Body.String(), "window.__OCTELIUM_GLOBALS__")
		})
	}

	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/assets/does-not-exist.js", nil))
	assert.Equal(t, http.StatusNotFound, w.Code)
	assert.NotContains(t, w.Body.String(), "window.__OCTELIUM_GLOBALS__")
}
