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

package saml

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/crewjam/saml"
	"github.com/crewjam/saml/samlidp"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/cluster/apiserver/apiserver/admin"
	"github.com/octelium/octelium/cluster/authserver/authserver/providers/utils"
	"github.com/octelium/octelium/cluster/common/celengine"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/common/metrics/metricstest"
	"github.com/octelium/octelium/cluster/common/tests"
	utils_cert "github.com/octelium/octelium/pkg/utils/cert"
	utils_types "github.com/octelium/octelium/pkg/utils/types"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	"github.com/stretchr/testify/assert"
	"golang.org/x/net/html"
)

func TestProvider(t *testing.T) {

	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	fakeC := tst.C

	cc, err := tst.C.OcteliumC.CoreV1Utils().GetClusterConfig(ctx)
	assert.Nil(t, err)

	adminSrv, err := admin.NewServer(ctx, &admin.Opts{
		OcteliumC:  fakeC.OcteliumC,
		IsEmbedded: true,
	})
	assert.Nil(t, err)

	ca, err := utils_cert.GenerateCARoot()
	assert.Nil(t, err)

	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	assert.Nil(t, err)

	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			Organization: []string{"Example Corp"},
			CommonName:   "example.com",
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	crt, err := utils_cert.GenerateCertificate(&template, ca.Certificate, ca.PrivateKey, true)
	assert.Nil(t, err)

	samlIDP, err := samlidp.New(samlidp.Options{
		Certificate: crt.Certificate,
		Key:         privateKey,

		Store: &samlidp.MemoryStore{},
		URL:   url.URL{Scheme: "https", Host: "idp.example.com"},
	})
	assert.Nil(t, err)

	md, err := xml.Marshal(samlIDP.IDP.Metadata())
	assert.Nil(t, err)

	idp, err := adminSrv.CreateIdentityProvider(ctx, &corev1.IdentityProvider{
		Metadata: &metav1.Metadata{
			Name: utilrand.GetRandomStringCanonical(8),
		},
		Spec: &corev1.IdentityProvider_Spec{
			Type: &corev1.IdentityProvider_Spec_Saml{
				Saml: &corev1.IdentityProvider_Spec_SAML{
					MetadataType: &corev1.IdentityProvider_Spec_SAML_Metadata{
						Metadata: string(md),
					},
				},
			},
		},
	})
	assert.Nil(t, err)

	provider, err := NewConnector(ctx, &utils.ProviderOpts{
		OcteliumC:     fakeC.OcteliumC,
		ClusterConfig: cc,
		Provider:      idp,
	})
	assert.Nil(t, err)

	state := utilrand.GetRandomStringCanonical(32)

	loginResp, err := provider.GetLogin(httptest.NewRequest("GET", "/", nil), state)
	assert.Nil(t, err)
	loginURL := loginResp.LoginURL

	myUser := &samlidp.User{
		Name:              utilrand.GetRandomStringCanonical(8),
		Email:             fmt.Sprintf("%s@example.com", utilrand.GetRandomStringCanonical(8)),
		PlaintextPassword: utils_types.StrToPtr(utilrand.GetRandomString(32)),
	}
	{

		myUsrJSON, err := json.Marshal(myUser)
		assert.Nil(t, err)

		req := httptest.NewRequest(http.MethodPut,
			fmt.Sprintf("https://idp.example.com/users/%s", myUser.Name),
			bytes.NewBuffer(myUsrJSON))
		rw := httptest.NewRecorder()
		samlIDP.ServeHTTP(rw, req)
		assert.Equal(t, http.StatusNoContent, rw.Code)
	}

	{

		samlSP := &samlidp.Service{
			Name:     utilrand.GetRandomStringCanonical(8),
			Metadata: *provider.sp.Metadata(),
		}

		md, err := xml.Marshal(provider.sp.Metadata())
		assert.Nil(t, err)

		req := httptest.NewRequest(http.MethodPut,
			fmt.Sprintf("https://idp.example.com/services/%s", samlSP.Name),
			bytes.NewBuffer(md))
		rw := httptest.NewRecorder()
		samlIDP.ServeHTTP(rw, req)
		assert.Equal(t, http.StatusNoContent, rw.Code)
	}
	{

	}

	var cookie string
	{
		req := httptest.NewRequest(http.MethodPost, "https://idp.example.com/login",
			bytes.NewBuffer([]byte(fmt.Sprintf("user=%s&password=%s", myUser.Name, *myUser.PlaintextPassword))))

		req.Header.Set("Content-type", "application/x-www-form-urlencoded")
		rw := httptest.NewRecorder()
		samlIDP.ServeHTTP(rw, req)
		assert.Equal(t, http.StatusOK, rw.Code)

		cookie = rw.Header().Get("Set-Cookie")
	}

	myShortCut := &samlidp.Shortcut{
		Name:              utilrand.GetRandomStringCanonical(8),
		ServiceProviderID: provider.sp.EntityID,
	}

	{
		jsn, err := json.Marshal(myShortCut)
		assert.Nil(t, err)
		req := httptest.NewRequest(http.MethodPut, fmt.Sprintf("https://idp.example.com/shortcuts/%s", myShortCut.Name),
			bytes.NewBuffer([]byte(jsn)))

		rw := httptest.NewRecorder()
		samlIDP.ServeHTTP(rw, req)
		assert.Equal(t, http.StatusNoContent, rw.Code)

	}
	var body []byte
	{

		req := httptest.NewRequest(http.MethodGet, loginURL,
			nil)
		req.Header.Set("Cookie", cookie)
		rw := httptest.NewRecorder()
		samlIDP.ServeHTTP(rw, req)
		assert.Equal(t, http.StatusOK, rw.Code)

		bb, err := io.ReadAll(rw.Result().Body)
		assert.Nil(t, err)
		rw.Result().Body.Close()
		body = bb

	}

	{

		samlResponse, relayState, err := extractFormFields(body)
		assert.Nil(t, err)

		req := httptest.NewRequest(http.MethodPost, "https://example.com/callback",
			bytes.NewBuffer([]byte(fmt.Sprintf("SAMLResponse=%s&RelayState=%s", samlResponse, relayState))))
		req.Header.Set("Content-type", "application/x-www-form-urlencoded")
		_, _ = provider.HandleCallback(req, loginResp)
	}

}

func extractFormFields(htmlBody []byte) (samlResponse, relayState string, err error) {
	doc, err := html.Parse(bytes.NewReader(htmlBody))
	if err != nil {
		return "", "", err
	}

	var traverse func(*html.Node)
	traverse = func(n *html.Node) {
		if n.Type == html.ElementNode && n.Data == "input" {
			var name, value string
			for _, attr := range n.Attr {
				if attr.Key == "name" {
					name = attr.Val
				}
				if attr.Key == "value" {
					value = attr.Val
				}
			}
			switch name {
			case "SAMLResponse":
				samlResponse = value
			case "RelayState":
				relayState = value
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			traverse(c)
		}
	}

	traverse(doc)
	return
}

func newTestIDPMetadata(t *testing.T) string {

	ca, err := utils_cert.GenerateCARoot()
	assert.Nil(t, err)

	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	assert.Nil(t, err)

	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			Organization: []string{"Example Corp"},
			CommonName:   "example.com",
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	crt, err := utils_cert.GenerateCertificate(&template, ca.Certificate, ca.PrivateKey, true)
	assert.Nil(t, err)

	samlIDP, err := samlidp.New(samlidp.Options{
		Certificate: crt.Certificate,
		Key:         privateKey,
		Store:       &samlidp.MemoryStore{},
		URL:         url.URL{Scheme: "https", Host: "idp.example.com"},
	})
	assert.Nil(t, err)

	md, err := xml.Marshal(samlIDP.IDP.Metadata())
	assert.Nil(t, err)

	return string(md)
}

func newSAMLIDP(metadata string, entityID string,
	identifierAttribute string) *corev1.IdentityProvider {
	return &corev1.IdentityProvider{
		Metadata: &metav1.Metadata{
			Name: utilrand.GetRandomStringCanonical(8),
			Uid:  utilrand.GetRandomStringCanonical(16),
		},
		Spec: &corev1.IdentityProvider_Spec{
			Type: &corev1.IdentityProvider_Spec_Saml{
				Saml: &corev1.IdentityProvider_Spec_SAML{
					EntityID:            entityID,
					IdentifierAttribute: identifierAttribute,
					MetadataType: &corev1.IdentityProvider_Spec_SAML_Metadata{
						Metadata: metadata,
					},
				},
			},
		},
		Status: &corev1.IdentityProvider_Status{
			Type: corev1.IdentityProvider_Status_SAML,
		},
	}
}

func TestGetAttrIdentifier(t *testing.T) {

	{
		ret := getAttrIdentifier(&corev1.IdentityProvider_Spec_SAML{})
		assert.Equal(t, defaultEmailAttr, ret)
	}

	{
		ret := getAttrIdentifier(&corev1.IdentityProvider_Spec_SAML{
			IdentifierAttribute: "",
		})
		assert.Equal(t, defaultEmailAttr, ret)
	}

	{
		ret := getAttrIdentifier(&corev1.IdentityProvider_Spec_SAML{
			IdentifierAttribute: "urn:oid:0.9.2342.19200300.100.1.1",
		})
		assert.Equal(t, "urn:oid:0.9.2342.19200300.100.1.1", ret)
	}
}

func TestGetValStr(t *testing.T) {

	newAssertion := func(statements ...saml.AttributeStatement) *saml.Assertion {
		return &saml.Assertion{
			AttributeStatements: statements,
		}
	}

	newAttr := func(name string, values ...string) saml.Attribute {
		attr := saml.Attribute{
			Name: name,
		}
		for _, v := range values {
			attr.Values = append(attr.Values, saml.AttributeValue{
				Value: v,
			})
		}
		return attr
	}

	{
		assert.Equal(t, "", getValStr(newAssertion(), "any"))
	}

	{
		assertion := newAssertion(saml.AttributeStatement{
			Attributes: []saml.Attribute{
				newAttr("email", "usr@example.com"),
			},
		})
		assert.Equal(t, "usr@example.com", getValStr(assertion, "email"))
		assert.Equal(t, "", getValStr(assertion, "other"))
	}

	{
		assertion := newAssertion(saml.AttributeStatement{
			Attributes: []saml.Attribute{
				newAttr("email"),
			},
		})
		assert.Equal(t, "", getValStr(assertion, "email"))
	}

	{
		assertion := newAssertion(saml.AttributeStatement{
			Attributes: []saml.Attribute{
				newAttr("email", "first@example.com", "second@example.com"),
			},
		})
		assert.Equal(t, "first@example.com", getValStr(assertion, "email"))
	}

	{
		assertion := newAssertion(
			saml.AttributeStatement{
				Attributes: []saml.Attribute{
					newAttr("name", "usr1"),
				},
			},
			saml.AttributeStatement{
				Attributes: []saml.Attribute{
					newAttr("email", "usr@example.com"),
				},
			},
		)
		assert.Equal(t, "usr@example.com", getValStr(assertion, "email"))
		assert.Equal(t, "usr1", getValStr(assertion, "name"))
	}

	{
		assertion := newAssertion(saml.AttributeStatement{
			Attributes: []saml.Attribute{
				newAttr(defaultEmailAttr, "usr@example.com"),
			},
		})
		assert.Equal(t, "usr@example.com", getValStr(assertion, defaultEmailAttr))
	}
}

func TestNewConnectorErrors(t *testing.T) {

	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	fakeC := tst.C

	cc, err := tst.C.OcteliumC.CoreV1Utils().GetClusterConfig(ctx)
	assert.Nil(t, err)

	{
		_, err := NewConnector(ctx, &utils.ProviderOpts{
			OcteliumC:     fakeC.OcteliumC,
			ClusterConfig: cc,
			Provider: &corev1.IdentityProvider{
				Metadata: &metav1.Metadata{
					Name: utilrand.GetRandomStringCanonical(8),
				},
				Spec: &corev1.IdentityProvider_Spec{},
			},
		})
		assert.NotNil(t, err)
	}

	{
		_, err := NewConnector(ctx, &utils.ProviderOpts{
			OcteliumC:     fakeC.OcteliumC,
			ClusterConfig: cc,
			Provider: &corev1.IdentityProvider{
				Metadata: &metav1.Metadata{
					Name: utilrand.GetRandomStringCanonical(8),
				},
				Spec: &corev1.IdentityProvider_Spec{
					Type: &corev1.IdentityProvider_Spec_Saml{
						Saml: &corev1.IdentityProvider_Spec_SAML{},
					},
				},
			},
		})
		assert.NotNil(t, err)
	}

	{
		_, err := NewConnector(ctx, &utils.ProviderOpts{
			OcteliumC:     fakeC.OcteliumC,
			ClusterConfig: cc,
			Provider:      newSAMLIDP("this is not valid xml", "", ""),
		})
		assert.NotNil(t, err)
	}

	{
		_, err := NewConnector(ctx, &utils.ProviderOpts{
			OcteliumC:     fakeC.OcteliumC,
			ClusterConfig: cc,
			Provider: &corev1.IdentityProvider{
				Metadata: &metav1.Metadata{
					Name: utilrand.GetRandomStringCanonical(8),
				},
				Spec: &corev1.IdentityProvider_Spec{
					Type: &corev1.IdentityProvider_Spec_Saml{
						Saml: &corev1.IdentityProvider_Spec_SAML{
							MetadataType: &corev1.IdentityProvider_Spec_SAML_MetadataURL{
								MetadataURL: "://not-a-valid-url",
							},
						},
					},
				},
			},
		})
		assert.NotNil(t, err)
	}
}

func TestNewConnectorEntityID(t *testing.T) {

	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	fakeC := tst.C

	cc, err := tst.C.OcteliumC.CoreV1Utils().GetClusterConfig(ctx)
	assert.Nil(t, err)

	metadata := newTestIDPMetadata(t)

	{
		idp := newSAMLIDP(metadata, "", "")

		c, err := NewConnector(ctx, &utils.ProviderOpts{
			OcteliumC:     fakeC.OcteliumC,
			ClusterConfig: cc,
			Provider:      idp,
		})
		assert.Nil(t, err, "%+v", err)

		assert.Equal(t, fmt.Sprintf("https://%s", cc.Status.Domain), c.sp.EntityID)
		assert.Equal(t, utils.GetCallbackURL(cc.Status.Domain), c.sp.AcsURL.String())

		assert.Equal(t, idp.Metadata.Name, c.Name())
		assert.Equal(t, "saml", c.Type())
		assert.Equal(t, idp.Metadata.Uid, c.Provider().Metadata.Uid)
	}

	{
		entityID := fmt.Sprintf("https://%s.example.com/sp", utilrand.GetRandomStringCanonical(8))

		c, err := NewConnector(ctx, &utils.ProviderOpts{
			OcteliumC:     fakeC.OcteliumC,
			ClusterConfig: cc,
			Provider:      newSAMLIDP(metadata, entityID, ""),
		})
		assert.Nil(t, err, "%+v", err)
		assert.Equal(t, entityID, c.sp.EntityID)
	}
}

type testIDP struct {
	idp *saml.IdentityProvider
	sp  *saml.EntityDescriptor
}

func (i *testIDP) GetServiceProvider(r *http.Request, serviceProviderID string) (*saml.EntityDescriptor, error) {
	return i.sp, nil
}

func newTestConnector(t *testing.T, aalRules []*corev1.IdentityProvider_Spec_AALRule) (*Connector, *testIDP) {
	ctx := context.Background()

	ca, err := utils_cert.GenerateCARoot()
	assert.Nil(t, err)

	ret := &testIDP{}
	ret.idp = &saml.IdentityProvider{
		Signer:                  ca.PrivateKey,
		Certificate:             ca.Certificate,
		MetadataURL:             url.URL{Scheme: "https", Host: "idp.example.com", Path: "/metadata"},
		SSOURL:                  url.URL{Scheme: "https", Host: "idp.example.com", Path: "/sso"},
		ServiceProviderProvider: ret,
	}

	md, err := xml.Marshal(ret.idp.Metadata())
	assert.Nil(t, err)

	celEngine, err := celengine.New(ctx, &celengine.Opts{})
	assert.Nil(t, err)

	idp := newSAMLIDP(string(md), "", "")
	idp.Spec.AalRules = aalRules

	c, err := NewConnector(ctx, &utils.ProviderOpts{
		ClusterConfig: &corev1.ClusterConfig{
			Status: &corev1.ClusterConfig_Status{
				Domain: "example.com",
			},
		},
		Provider:  idp,
		CELEngine: celEngine,
	})
	assert.Nil(t, err)

	ret.sp = c.sp.Metadata()

	return c, ret
}

func (i *testIDP) getResponse(t *testing.T, login *utils.GetLoginResponse,
	attrs []saml.Attribute, update func(assertion *saml.Assertion)) string {

	req, err := saml.NewIdpAuthnRequest(i.idp, httptest.NewRequest(http.MethodGet, login.LoginURL, nil))
	assert.Nil(t, err)
	err = req.Validate()
	assert.Nil(t, err)

	err = saml.DefaultAssertionMaker{}.MakeAssertion(req, &saml.Session{
		ID:               utilrand.GetRandomStringCanonical(8),
		CreateTime:       time.Now(),
		ExpireTime:       time.Now().Add(time.Hour),
		Index:            utilrand.GetRandomStringCanonical(8),
		NameID:           utilrand.GetRandomStringCanonical(8),
		CustomAttributes: attrs,
	})
	assert.Nil(t, err)

	if update != nil {
		update(req.Assertion)
	}

	form, err := req.PostBinding()
	assert.Nil(t, err)

	return form.SAMLResponse
}

func newTestCallbackReq(response string) *http.Request {
	req := httptest.NewRequest(http.MethodPost, "https://example.com/callback",
		strings.NewReader(url.Values{
			"SAMLResponse": {response},
			"RelayState":   {utilrand.GetRandomStringCanonical(36)},
		}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	return req
}

func newTestAttribute(name string, values ...string) saml.Attribute {
	ret := saml.Attribute{
		Name: name,
	}
	for _, val := range values {
		ret.Values = append(ret.Values, saml.AttributeValue{
			Type:  "xs:string",
			Value: val,
		})
	}

	return ret
}

func TestHandleCallback(t *testing.T) {

	newAALRule := func(match string, aal corev1.IdentityProvider_Spec_AALRule_AAL) *corev1.IdentityProvider_Spec_AALRule {
		return &corev1.IdentityProvider_Spec_AALRule{
			Condition: &corev1.Condition{
				Type: &corev1.Condition_Match{
					Match: match,
				},
			},
			Aal: aal,
		}
	}

	c, idp := newTestConnector(t, []*corev1.IdentityProvider_Spec_AALRule{
		newAALRule(`ctx.assertion.contains("SignatureValue") || ctx.assertion.contains("X509Certificate")`,
			corev1.IdentityProvider_Spec_AALRule_AAL3),
		newAALRule(`ctx.assertion.contains("multipleauthn")`,
			corev1.IdentityProvider_Spec_AALRule_AAL2),
	})

	email := fmt.Sprintf("%s@example.com", utilrand.GetRandomStringCanonical(8))
	emailAttr := newTestAttribute(defaultEmailAttr, email)

	doCallback := func(attrs []saml.Attribute, update func(assertion *saml.Assertion)) (*corev1.Session_Status_Authentication_Info, error) {
		login, err := c.GetLogin(httptest.NewRequest(http.MethodGet, "/", nil), utilrand.GetRandomStringCanonical(36))
		assert.Nil(t, err)

		return c.HandleCallback(newTestCallbackReq(idp.getResponse(t, login, attrs, update)), login)
	}

	{
		info, err := doCallback([]saml.Attribute{emailAttr}, nil)
		assert.Nil(t, err, "%+v", err)
		assert.Equal(t, email, info.GetIdentityProvider().Identifier)
		assert.Equal(t, email, info.GetIdentityProvider().Email)
		assert.Equal(t, corev1.Session_Status_Authentication_Info_AAL_UNSET, info.Aal)
	}

	{
		info, err := doCallback([]saml.Attribute{
			emailAttr,
			newTestAttribute("http://schemas.microsoft.com/claims/authnmethodsreferences",
				"http://schemas.microsoft.com/claims/multipleauthn"),
		}, nil)
		assert.Nil(t, err, "%+v", err)
		assert.Equal(t, corev1.Session_Status_Authentication_Info_AAL2, info.Aal)
	}

	{
		var groups []string
		for range 2000 {
			groups = append(groups, utilrand.GetRandomStringCanonical(36))
		}
		info, err := doCallback([]saml.Attribute{
			emailAttr,
			newTestAttribute("groups", groups...),
		}, nil)
		assert.Nil(t, err, "%+v", err)
		assert.Equal(t, email, info.GetIdentityProvider().Identifier)
	}

	{
		_, err := doCallback(nil, nil)
		assert.NotNil(t, err)
	}

	{
		_, err := doCallback([]saml.Attribute{emailAttr}, func(assertion *saml.Assertion) {
			assertion.Conditions.AudienceRestrictions = nil
		})
		assert.Nil(t, err, "%+v", err)
	}

	{
		_, err := doCallback([]saml.Attribute{emailAttr}, func(assertion *saml.Assertion) {
			assertion.Conditions.AudienceRestrictions = append(assertion.Conditions.AudienceRestrictions,
				saml.AudienceRestriction{
					Audience: saml.Audience{Value: "https://other.example.com"},
				})
		})
		assert.Nil(t, err, "%+v", err)
	}

	{
		_, err := doCallback([]saml.Attribute{emailAttr}, func(assertion *saml.Assertion) {
			assertion.Conditions.AudienceRestrictions = []saml.AudienceRestriction{
				{
					Audience: saml.Audience{Value: "https://other.example.com"},
				},
			}
		})
		assert.NotNil(t, err)
	}

	{
		login, err := c.GetLogin(httptest.NewRequest(http.MethodGet, "/", nil), utilrand.GetRandomStringCanonical(36))
		assert.Nil(t, err)
		response := idp.getResponse(t, login, []saml.Attribute{emailAttr}, nil)

		otherLogin, err := c.GetLogin(httptest.NewRequest(http.MethodGet, "/", nil), utilrand.GetRandomStringCanonical(36))
		assert.Nil(t, err)

		_, err = c.HandleCallback(newTestCallbackReq(response), otherLogin)
		assert.NotNil(t, err)
	}

	{
		_, otherIDP := newTestConnector(t, nil)

		login, err := c.GetLogin(httptest.NewRequest(http.MethodGet, "/", nil), utilrand.GetRandomStringCanonical(36))
		assert.Nil(t, err)

		_, err = c.HandleCallback(newTestCallbackReq(
			otherIDP.getResponse(t, login, []saml.Attribute{emailAttr}, nil)), login)
		assert.NotNil(t, err)
	}
}

func TestHandleCallbackMaliciousResponse(t *testing.T) {

	c, _ := newTestConnector(t, nil)

	login, err := c.GetLogin(httptest.NewRequest(http.MethodGet, "/", nil), utilrand.GetRandomStringCanonical(36))
	assert.Nil(t, err)

	getResponse := func(signedInfo, digestValue, content string) string {
		return fmt.Sprintf(`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="id1" Version="2.0">`+
			`<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo>`+
			`<ds:CanonicalizationMethod Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315"/>`+
			`<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>`+
			`<ds:Reference URI="#id1"><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>`+
			`<ds:DigestValue>%s</ds:DigestValue></ds:Reference>%s</ds:SignedInfo>`+
			`<ds:SignatureValue>AA==</ds:SignatureValue></ds:Signature>%s</samlp:Response>`,
			digestValue, signedInfo, content)
	}

	getNested := func(depth int) string {
		return strings.Repeat("<a>", depth) + strings.Repeat("</a>", depth)
	}

	for _, response := range []string{
		"",
		"<",
		getResponse(getNested(4000), "AA==", ""),
		getResponse("", "AA==", getNested(20000)),
		getResponse("", strings.Repeat("A<!---->", 40000), ""),
		getResponse(strings.Repeat("<!---->", 40000), "AA==", ""),
	} {
		req := newTestCallbackReq(base64.StdEncoding.EncodeToString([]byte(response)))
		err := req.ParseForm()
		assert.Nil(t, err)

		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		startedAt := time.Now()

		_, err = c.HandleCallback(req, login)
		assert.NotNil(t, err)

		assert.Less(t, time.Since(startedAt), 2*time.Second)
		runtime.ReadMemStats(&after)
		assert.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(64*1024*1024))
	}

	{
		_, err := c.HandleCallback(newTestCallbackReq("%%%"), login)
		assert.NotNil(t, err)
	}
}

func TestCheckResponse(t *testing.T) {
	getReq := func(comments int) *http.Request {
		return newTestCallbackReq(base64.StdEncoding.EncodeToString(
			[]byte("<a>" + strings.Repeat("<!-- c -->", comments) + "</a>")))
	}

	assert.Nil(t, checkResponse(getReq(0)))
	assert.Nil(t, checkResponse(getReq(maxResponseComments)))
	assert.NotNil(t, checkResponse(getReq(maxResponseComments+1)))
	assert.NotNil(t, checkResponse(newTestCallbackReq("%%%")))
	assert.Nil(t, checkResponse(httptest.NewRequest(http.MethodGet, "https://example.com/callback", nil)))
}

func TestProviderRequestMetrics(t *testing.T) {
	ctx := context.Background()
	reader := metricstest.New(t)
	metadata := newTestIDPMetadata(t)

	metadataSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/metadata" {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Write([]byte(metadata))
	}))
	t.Cleanup(metadataSrv.Close)

	getCount := func(outcome string) int {
		return reader.GetCount(metrics.AuthenticationProviderOperationDuration.Definition,
			metrics.AttrAuthenticationProviderType.String("SAML"),
			metrics.AttrOperation.String(metrics.AuthenticationProviderOperationMetadata), metrics.AttrOutcome.String(outcome))
	}

	newConnector := func(idp *corev1.IdentityProvider) error {
		_, err := NewConnector(ctx, &utils.ProviderOpts{
			ClusterConfig: &corev1.ClusterConfig{
				Status: &corev1.ClusterConfig_Status{Domain: "example.com"},
			},
			Provider: idp,
		})
		return err
	}

	assert.Nil(t, newConnector(newSAMLIDP(metadata, "", "")))
	assert.Empty(t, reader.ListPoints(metrics.AuthenticationProviderOperationDuration.Definition))

	idp := newSAMLIDP("", "", "")
	idp.Spec.GetSaml().MetadataType = &corev1.IdentityProvider_Spec_SAML_MetadataURL{
		MetadataURL: metadataSrv.URL + "/metadata",
	}
	assert.Nil(t, newConnector(idp))
	assert.Equal(t, 1, getCount(metrics.OutcomeSuccess))

	idp.Spec.GetSaml().MetadataType = &corev1.IdentityProvider_Spec_SAML_MetadataURL{
		MetadataURL: metadataSrv.URL + "/unavailable",
	}
	assert.NotNil(t, newConnector(idp))
	assert.Equal(t, 1, getCount(metrics.OutcomeFailure))
	assert.Equal(t, 2, reader.GetCount(metrics.AuthenticationProviderOperationDuration.Definition))
}
