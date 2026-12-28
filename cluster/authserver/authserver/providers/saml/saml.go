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
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/asaskevich/govalidator"
	"github.com/crewjam/saml"
	"github.com/crewjam/saml/samlsp"
	"github.com/octelium/octelium/apis/main/authv1"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/cluster/authserver/authserver/providers/utils"
	"github.com/octelium/octelium/cluster/common/celengine"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/pkg/apiutils/umetav1"
	utils_types "github.com/octelium/octelium/pkg/utils/types"
	"github.com/pkg/errors"
	"go.uber.org/zap"
)

const maxResponseComments = 32

type Connector struct {
	c         *corev1.IdentityProvider
	cc        *corev1.ClusterConfig
	sp        *saml.ServiceProvider
	celEngine *celengine.CELEngine
}

func NewConnector(ctx context.Context, opts *utils.ProviderOpts) (*Connector, error) {

	if opts.Provider.Spec.GetSaml() == nil {
		return nil, errors.Errorf("Not a SAML provider")
	}
	conf := opts.Provider.Spec.GetSaml()

	idpMetadata, err := func() (*saml.EntityDescriptor, error) {

		switch conf.MetadataType.(type) {
		case *corev1.IdentityProvider_Spec_SAML_Metadata:
			return samlsp.ParseMetadata([]byte(conf.GetMetadata()))
		case *corev1.IdentityProvider_Spec_SAML_MetadataURL:
			idpMetadataURL, err := url.Parse(conf.GetMetadataURL())
			if err != nil {
				return nil, err
			}
			return utils.DoRequest(ctx, opts.Provider, metrics.AuthenticationProviderOperationMetadata, func() (*saml.EntityDescriptor, error) {
				return samlsp.FetchMetadata(ctx, &http.Client{
					Timeout: 10 * time.Second,
					Transport: &http.Transport{
						TLSHandshakeTimeout: 5 * time.Second,
					},
				}, *idpMetadataURL)
			})
		default:
			return nil, errors.Errorf("Either metadata or metadataURL must be supplied")
		}
	}()
	if err != nil {
		return nil, err
	}

	ret := &Connector{
		c:         opts.Provider,
		cc:        opts.ClusterConfig,
		celEngine: opts.CELEngine,
		sp: &saml.ServiceProvider{
			EntityID: func() string {
				if conf.EntityID != "" {
					return conf.EntityID
				}
				return fmt.Sprintf("https://%s", opts.ClusterConfig.Status.Domain)
			}(),
			AcsURL: func() url.URL {
				ret, err := url.Parse(utils.GetCallbackURL(opts.ClusterConfig.Status.Domain))
				if err != nil {
					return url.URL{}
				}
				return *ret
			}(),

			IDPMetadata: idpMetadata,
			ForceAuthn:  utils_types.BoolToPtr(conf.ForceAuthn),
		},
	}

	ret.sp.ValidateAudienceRestriction = ret.validateAudienceRestriction

	return ret, nil
}

func (c *Connector) Name() string {
	return c.c.Metadata.Name
}

func (c *Connector) AuthenticateAssertion(ctx context.Context,
	req *authv1.AuthenticateWithAssertionRequest) (*corev1.User, *corev1.Session_Status_Authentication_Info, error) {
	return nil, nil, errors.Errorf("AuthenticateAssertion is unimplemented")
}

func (c *Connector) Provider() *corev1.IdentityProvider {
	return c.c
}

func (c *Connector) Type() string {
	return "saml"
}

func (c *Connector) GetLogin(r *http.Request, state string) (*utils.GetLoginResponse, error) {

	ssoURL := c.sp.GetSSOBindingLocation(saml.HTTPRedirectBinding)

	authenReq, err := c.sp.MakeAuthenticationRequest(ssoURL, saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	if err != nil {
		return nil, err
	}

	url, err := authenReq.Redirect(state, c.sp)
	if err != nil {
		return nil, err
	}

	return &utils.GetLoginResponse{
		LoginURL: url.String(),
		ReqID:    authenReq.ID,
	}, nil
}

func (c *Connector) HandleCallback(r *http.Request, login *utils.GetLoginResponse) (*corev1.Session_Status_Authentication_Info, error) {

	conf := c.c.Spec.GetSaml()
	reqID := login.ReqID

	if err := checkResponse(r); err != nil {
		return nil, err
	}

	assertion, err := c.sp.ParseResponse(r, []string{reqID})
	if err != nil {
		if merr, ok := err.(*saml.InvalidResponseError); ok {
			zap.L().Debug("Could not validate SAML responses",
				zap.Error(merr), zap.Error(merr.PrivateErr))
		} else {
			zap.L().Debug("Could not validate SAML responses", zap.Error(err))
		}
		return nil, err
	}
	if assertion == nil {
		return nil, errors.Errorf("Nil assertion")
	}

	assertion.Signature = nil

	var assertionStr string
	if assertionBytes, err := xml.Marshal(assertion); err == nil {
		assertionStr = string(assertionBytes)
	}

	identifier := getValStr(assertion, getAttrIdentifier(conf))
	if identifier == "" {
		return nil, errors.Errorf("Could not get identifier")
	}

	email := ""
	if govalidator.IsEmail(identifier) {
		email = identifier
	} else {
		email = getValStr(assertion, defaultEmailAttr)
	}

	ret := &corev1.Session_Status_Authentication_Info{
		Type: corev1.Session_Status_Authentication_Info_IDENTITY_PROVIDER,
		Details: &corev1.Session_Status_Authentication_Info_IdentityProvider_{
			IdentityProvider: &corev1.Session_Status_Authentication_Info_IdentityProvider{
				IdentityProviderRef: umetav1.GetObjectReference(c.c),
				Type:                corev1.IdentityProvider_Status_SAML,

				Identifier: identifier,
				Email:      email,
			},
		},
		Aal: utils.GetAAL(r.Context(), &utils.GetAALReq{
			CelEngine: c.celEngine,
			Rules:     c.c.Spec.AalRules,
			Assertion: assertionStr,
		}),
	}

	return ret, nil

}

func checkResponse(r *http.Request) error {
	responseBytes, err := base64.StdEncoding.DecodeString(r.PostFormValue("SAMLResponse"))
	if err != nil {
		return errors.Errorf("Could not decode the SAML response: %+v", err)
	}

	if bytes.Count(responseBytes, []byte("<!--")) > maxResponseComments {
		return errors.Errorf("Too many comments in the SAML response")
	}

	return nil
}

func (c *Connector) validateAudienceRestriction(assertion *saml.Assertion) error {
	restrictions := assertion.Conditions.AudienceRestrictions
	if len(restrictions) == 0 {
		return nil
	}

	for i := range restrictions {
		for _, audience := range restrictions[i].AllAudiences() {
			if audience.Value == c.sp.EntityID {
				return nil
			}
		}
	}

	return errors.Errorf("The assertion audience does not include %s", c.sp.EntityID)
}

func getValStr(assertion *saml.Assertion, name string) string {
	for _, attrStatement := range assertion.AttributeStatements {
		for _, attr := range attrStatement.Attributes {
			if attr.Name == name {
				if len(attr.Values) > 0 {
					return attr.Values[0].Value
				}
			}
		}
	}
	return ""
}

const defaultEmailAttr = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress"

func getAttrIdentifier(conf *corev1.IdentityProvider_Spec_SAML) string {
	if conf.IdentifierAttribute != "" {
		return conf.IdentifierAttribute
	}

	return defaultEmailAttr
}
