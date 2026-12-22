// Copyright Octelium Labs, LLC. All rights reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package authenticator

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/asaskevich/govalidator"
	"github.com/go-resty/resty/v2"
	"github.com/octelium/octelium/apis/client/cliconfigv1"
	"github.com/octelium/octelium/apis/main/authv1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/client/common/authc"
	"github.com/octelium/octelium/client/common/cliutils"
	"github.com/octelium/octelium/client/common/cliutils/secretfile"
	authn "github.com/octelium/octelium/client/common/commands/auth/authenticator"
	"github.com/octelium/octelium/client/common/db"
	"github.com/octelium/octelium/pkg/apiutils/umetav1"
	"github.com/octelium/octelium/pkg/grpcerr"
	"github.com/octelium/octelium/pkg/utils/ldflags"
	"github.com/pkg/errors"
	"go.uber.org/zap"
)

type AuthenticateOpts struct {
	Domain        string
	AuthToken     string
	AuthTokenFile string
	Assertion     *AuthenticateOptsAssertion
	IsWeb         bool
	Scopes        []string
	CodeVerifier  []byte
}

type AuthenticateOptsAssertion struct {
	Arg string

	Assertion           string
	IdentityProviderRef *metav1.ObjectReference
}

var ErrAuthenticationRequired = errors.Errorf(
	"Interactive authentication is not available in this mode. Please authenticate yourself first")

type nonInteractiveCtxKey struct{}

func WithNonInteractive(ctx context.Context) context.Context {
	return context.WithValue(ctx, nonInteractiveCtxKey{}, true)
}

func IsNonInteractive(ctx context.Context) bool {
	ret, ok := ctx.Value(nonInteractiveCtxKey{}).(bool)
	return ok && ret
}

func isAuthProxyMode() bool {
	return os.Getenv("OCTELIUM_AUTH_PROXY_SOCKET") != ""
}

func Authenticate(ctx context.Context, opts *AuthenticateOpts) error {

	if isAuthProxyMode() {
		zap.L().Debug("Auth proxy mode. No need to authenticate")
		return nil
	}

	if db.IsStaticAccessToken() {
		zap.L().Debug("static accessToken mode. No need to authenticate")
		return nil
	}

	authC, err := newAuthenticator(ctx, opts)
	if err != nil {
		return err
	}

	return authC.run(ctx)
}

func StartGetAccessToken(ctx context.Context, domain string) {

	if isAuthProxyMode() {
		zap.L().Debug("Auth proxy mode. No need to periodically fetch access token")
		return
	}

	if db.IsStaticAccessToken() {
		zap.L().Debug("static accessToken mode. No need to periodically fetch access token")
		return
	}

	go func(ctx context.Context) {

		tickerCh := time.NewTicker(5 * time.Minute)
		defer tickerCh.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tickerCh.C:
				_, err := GetAccessToken(ctx, domain)
				if err != nil {
					zap.L().Warn("Could not get access token", zap.Error(err))
				}
			}

		}
	}(ctx)
}

func GetAccessToken(ctx context.Context, domain string) (string, error) {
	return getAccessToken(ctx, domain, false)
}

func RenewAccessToken(ctx context.Context, domain string) (string, error) {
	return getAccessToken(ctx, domain, true)
}

func getAccessToken(ctx context.Context, domain string, isRenew bool) (string, error) {

	if isAuthProxyMode() {
		return "", nil
	}

	if db.IsStaticAccessToken() {
		return db.GetStaticAccessToken()
	}

	authC, err := newAuthenticator(ctx, &AuthenticateOpts{
		Domain: domain,
	})
	if err != nil {
		return "", err
	}
	defer authC.c.Close()

	authC.isRenew = isRenew

	return authC.doGetAccessToken(ctx)
}

func Reauthenticate(ctx context.Context, domain string) error {

	if isAuthProxyMode() || db.IsStaticAccessToken() {
		return errors.Errorf("Cannot authenticate with an Authenticator in this mode")
	}

	a, err := newAuthenticator(ctx, &AuthenticateOpts{
		Domain: domain,
	})
	if err != nil {
		return err
	}
	defer a.c.Close()

	unlock, err := cliutils.GetDBFromCtx(ctx).LockRefresh(ctx)
	if err != nil {
		return err
	}
	defer unlock()

	resp, err := a.c.C().GetAvailableAuthenticator(ctx, &authv1.GetAvailableAuthenticatorRequest{})
	if err != nil {
		return err
	}

	if resp.MainAuthenticator.GetStatus().GetType() != authv1.Authenticator_Status_TPM {
		return errors.Errorf("No Authenticator that can be automatically used")
	}

	return authn.DoAuthenticate(ctx, a.domain, a.c, umetav1.GetObjectReference(resp.MainAuthenticator))
}

type authenticator struct {
	domain    string
	skipStore bool
	opts      *AuthenticateOpts
	at        *cliconfigv1.State_Domain

	isAuthentication bool
	isRefresh        bool
	isRenew          bool

	c *authc.Client
}

func newAuthenticator(ctx context.Context, opts *AuthenticateOpts) (*authenticator, error) {
	if opts == nil {
		opts = &AuthenticateOpts{}
	}
	var err error

	if opts.Domain == "" {
		opts.Domain = os.Getenv("OCTELIUM_DOMAIN")
		if opts.Domain == "" {
			return nil, errors.Errorf("The Cluster domain is not set. Set the domain either via the --domain flag or the OCTELIUM_DOMAIN environment variable...")
		}
	}

	ret := &authenticator{
		opts:      opts,
		domain:    opts.Domain,
		skipStore: false,
	}

	if isAuthProxyMode() || db.IsStaticAccessToken() {
		return ret, nil
	}

	ret.c, err = cliutils.NewAuthClient(ctx, opts.Domain, nil)
	if err != nil {
		return nil, err
	}

	if ret.opts != nil {
		if ret.opts.AuthToken == "" && ret.opts.AuthTokenFile == "" && ret.opts.Assertion == nil {
			switch {
			case os.Getenv("OCTELIUM_AUTH_TOKEN") != "":
				ret.opts.AuthToken = os.Getenv("OCTELIUM_AUTH_TOKEN")
			case os.Getenv("OCTELIUM_AUTH_TOKEN_FILE") != "":
				ret.opts.AuthTokenFile = os.Getenv("OCTELIUM_AUTH_TOKEN_FILE")
			case os.Getenv("OCTELIUM_AUTH_ASSERTION") != "":
				ret.opts.Assertion = &AuthenticateOptsAssertion{
					Arg: os.Getenv("OCTELIUM_AUTH_ASSERTION"),
				}
			}
		}
	}

	if at, err := cliutils.GetDBFromCtx(ctx).Get(ret.domain); err == nil {
		ret.at = at
	} else if !cliutils.GetDBFromCtx(ctx).ErrorIsNotFound(err) {
		return nil, errors.Errorf("Could not fetch access token from DB: %+v", err)
	}

	if ret.at == nil {
		ret.isAuthentication = true
	} else if HasValidRefreshToken(ret.at) {
		ret.isRefresh = true
	} else {
		ret.isAuthentication = true
	}

	return ret, nil
}

func (a *authenticator) run(ctx context.Context) error {
	defer a.c.Close()

	if _, err := a.doGetAccessToken(ctx); err != nil {
		return err
	}

	return nil
}

func (a *authenticator) doGetAccessToken(ctx context.Context) (string, error) {

	if isAuthProxyMode() {
		return "", nil
	}

	if db.IsStaticAccessToken() {
		return db.GetStaticAccessToken()
	}

	switch {
	case a.isRefresh:
		if !a.needsNewAccessToken() {
			return a.at.SessionToken.AccessToken, nil
		}

		accessToken, err := a.refreshAccessToken(ctx)
		if errors.Is(err, errRefreshTokenRejected) {
			a.isRefresh = false
			a.isAuthentication = true
			return a.doGetAccessToken(ctx)
		}

		return accessToken, err
	case a.isAuthentication:
		if a.opts.IsWeb && IsNonInteractive(ctx) {
			return "", ErrAuthenticationRequired
		}

		switch {
		case a.opts.IsWeb:
			return a.doWebAuthentication(ctx)
		case a.opts.AuthToken != "" || a.opts.AuthTokenFile != "":
			authToken, err := a.getAuthToken()
			if err != nil {
				return "", err
			}
			sessTkn, err := a.c.C().AuthenticateWithAuthenticationToken(ctx,
				&authv1.AuthenticateWithAuthenticationTokenRequest{
					AuthenticationToken: authToken,
					Scopes:              a.opts.Scopes,
					CodeVerifier:        a.opts.CodeVerifier,
				})
			if err != nil {
				return "", err
			}
			if err := cliutils.GetDBFromCtx(ctx).SetSessionToken(a.domain, sessTkn); err != nil {
				return "", err
			}

			if err := a.doPostAuth(ctx); err != nil {
				zap.L().Debug("Could not doPostAuth", zap.Error(err))
			}

			return sessTkn.AccessToken, nil
		case a.opts.Assertion != nil:
			assertionArgs, err := a.getAssertion(ctx)
			if err != nil {
				return "", err
			}
			sessTkn, err := a.c.C().AuthenticateWithAssertion(ctx, &authv1.AuthenticateWithAssertionRequest{
				Scopes:              a.opts.Scopes,
				Assertion:           assertionArgs.assertion,
				IdentityProviderRef: assertionArgs.identityProviderRef,
			})
			if err != nil {
				return "", err
			}
			if err := cliutils.GetDBFromCtx(ctx).SetSessionToken(a.domain, sessTkn); err != nil {
				return "", err
			}

			return sessTkn.AccessToken, nil
		default:
			if IsNonInteractive(ctx) {
				return "", ErrAuthenticationRequired
			}

			if !cliutils.IsSuggestedWorkloadHost() {
				return a.doWebAuthentication(ctx)
			} else {
				return "",
					errors.Errorf(
						`
You must choose the authentication type: either with an authentication token using the --auth-token flag, or using the web Portal using the --web flag`)
			}
		}
	default:
		return "", errors.Errorf("Neither a refresh nor an authentication flow")
	}

}

func (a *authenticator) getAuthToken() (string, error) {
	if a.opts.AuthToken != "" {
		return a.opts.AuthToken, nil
	}

	ret, err := secretfile.Read(a.opts.AuthTokenFile)
	if err != nil {
		return "", errors.Errorf("Could not get the authentication Token: %v", err)
	}

	return ret, nil
}

var errRefreshTokenRejected = errors.New("The refresh token was rejected by the Cluster")

func (a *authenticator) refreshAccessToken(ctx context.Context) (string, error) {
	unlock, err := cliutils.GetDBFromCtx(ctx).LockRefresh(ctx)
	if err != nil {
		return "", err
	}
	defer unlock()

	if renewed := a.getRenewedSessionToken(ctx); renewed != nil {
		zap.L().Debug("The session token has already been renewed while waiting to renew it",
			zap.String("domain", a.domain))
		return renewed.AccessToken, nil
	}

	if resp, err := a.c.C().GetAvailableAuthenticator(ctx,
		&authv1.GetAvailableAuthenticatorRequest{}); err == nil {
		if resp.MainAuthenticator != nil {
			if err := authn.DoAuthenticate(ctx,
				a.domain, a.c, umetav1.GetObjectReference(resp.MainAuthenticator)); err == nil {
				sessTkn, err := cliutils.GetDBFromCtx(ctx).GetSessionToken(a.domain)
				if err != nil {
					return "", err
				}

				zap.L().Debug("Successfully authenticated with main Authenticator",
					zap.Any("authenticator", resp.MainAuthenticator))

				return sessTkn.AccessToken, nil
			} else {
				zap.L().Warn("Could not DoAuthenticate for Authenticator",
					zap.Error(err), zap.Any("authenticator", resp.MainAuthenticator))
			}
		}

	} else if grpcerr.IsUnimplemented(err) {
		zap.L().Debug("GetAvailableAuthenticator is not implemented at the Cluster.")
	} else {
		zap.L().Debug("Could not getAvailableAuthenticator", zap.Error(err))
	}

	sessTkn, err := a.c.C().AuthenticateWithRefreshToken(ctx, &authv1.AuthenticateWithRefreshTokenRequest{})
	if err != nil {
		if grpcerr.AlreadyExists(err) || grpcerr.IsUnauthenticated(err) {
			if renewed := a.getRenewedSessionToken(ctx); renewed != nil {
				zap.L().Debug("The session token has already been renewed by another client",
					zap.String("domain", a.domain))
				return renewed.AccessToken, nil
			}
		}

		if grpcerr.AlreadyExists(err) {
			return a.at.SessionToken.AccessToken, nil
		}
		if grpcerr.IsUnauthenticated(err) {
			if err := cliutils.GetDBFromCtx(ctx).DeleteStaleSessionToken(a.domain,
				a.at.GetSessionToken().GetRefreshToken()); err != nil {
				zap.L().Debug("Could not delete the stale session token",
					zap.String("domain", a.domain), zap.Error(err))
			}

			return "", errRefreshTokenRejected
		}

		return "", err
	}
	if err := cliutils.GetDBFromCtx(ctx).SetSessionToken(a.domain, sessTkn); err != nil {
		return "", err
	}

	return sessTkn.AccessToken, nil
}

func (a *authenticator) getRenewedSessionToken(ctx context.Context) *authv1.SessionToken {
	at, err := cliutils.GetDBFromCtx(ctx).Get(a.domain)
	if err != nil {
		return nil
	}

	if at.GetSessionToken().GetRefreshToken() == a.at.GetSessionToken().GetRefreshToken() ||
		!HasValidRefreshToken(at) || NeedsNewAccessToken(at) {
		return nil
	}

	return at.SessionToken
}

func (a *authenticator) doWebAuthentication(ctx context.Context) (string, error) {
	zap.L().Debug("Starting web authentication flow")
	scopes := func() []string {
		if a.opts != nil {
			return a.opts.Scopes
		}
		return nil
	}()
	webAuthC, err := NewWebAuthenticator(&WebAuthenticatorOpts{
		Domain: a.domain,
		Scopes: scopes,
	})
	if err != nil {
		return "", err
	}
	defer webAuthC.Close()

	if err := webAuthC.Start(ctx); err != nil {
		return "", err
	}

	cmd, err := cliutils.OpenFileByDefaultAppCmd(webAuthC.GetLoginURL())
	if err != nil {
		return "", err
	}

	go func() {
		zap.L().Debug("running the browser to authenticate user")
		if err := cmd.Run(); err != nil {
			zap.L().Warn("Could not run browser command", zap.Error(err))
		}
	}()

	cliutils.LineNotify("Please authenticate yourself using Octelium web Portal\n")
	cliutils.LineInfo("Waiting for you to approve the login in your browser. Press Ctrl-C to cancel.\n")

	if err := webAuthC.Wait(ctx); err != nil {
		return "", err
	}

	at, err := cliutils.GetDBFromCtx(ctx).GetSessionToken(a.domain)
	if err != nil {
		return "", err
	}
	return at.AccessToken, nil
}

func (a *authenticator) needsNewAccessToken() bool {
	return a.isRenew || NeedsNewAccessToken(a.at)
}

func NeedsNewAccessToken(at *cliconfigv1.State_Domain) bool {
	if at == nil || at.SessionToken == nil || !at.SessionTokenSetAt.IsValid() {
		return true
	}

	renewAt := GetAccessTokenRenewAt(at)
	if renewAt.IsZero() {
		return false
	}

	return time.Now().After(renewAt)
}

func GetAccessTokenRenewAt(at *cliconfigv1.State_Domain) time.Time {
	if at == nil || at.SessionToken == nil || !at.SessionTokenSetAt.IsValid() ||
		at.SessionToken.ExpiresIn == 0 {
		return time.Time{}
	}

	return at.SessionTokenSetAt.AsTime().
		Add(time.Second * time.Duration(at.SessionToken.ExpiresIn)).
		Add(getExpirationGap(at.SessionToken.ExpiresIn))
}

func GetAccessTokenExpiresAt(at *cliconfigv1.State_Domain) time.Time {
	if at == nil || at.SessionToken == nil || !at.SessionTokenSetAt.IsValid() ||
		at.SessionToken.ExpiresIn == 0 {
		return time.Time{}
	}

	return at.SessionTokenSetAt.AsTime().
		Add(time.Second * time.Duration(at.SessionToken.ExpiresIn))
}

func GetRefreshTokenExpiresAt(at *cliconfigv1.State_Domain) time.Time {
	if at == nil || at.SessionToken == nil || !at.SessionTokenSetAt.IsValid() ||
		at.SessionToken.RefreshTokenExpiresIn == 0 {
		return time.Time{}
	}

	return at.SessionTokenSetAt.AsTime().
		Add(time.Second * time.Duration(at.SessionToken.RefreshTokenExpiresIn))
}

func HasValidRefreshToken(at *cliconfigv1.State_Domain) bool {
	expiresAt := GetRefreshTokenExpiresAt(at)
	if expiresAt.IsZero() {
		return false
	}

	return time.Now().Before(expiresAt)
}

func getExpirationGap(nextRenewSeconds int64) time.Duration {
	if nextRenewSeconds < 3600 {
		return time.Duration(-600 * time.Second)
	}
	return time.Duration(-1 * int64(nextRenewSeconds/2) * int64(time.Second))
}

type assertionArgs struct {
	identityProviderRef *metav1.ObjectReference
	assertion           string
}

func (a *authenticator) getAssertion(ctx context.Context) (*assertionArgs, error) {
	var err error
	if a.opts.Assertion == nil {
		return nil, errors.Errorf("No assertion argument found")
	}

	if a.opts.Assertion.Assertion != "" {
		return &assertionArgs{
			assertion:           a.opts.Assertion.Assertion,
			identityProviderRef: a.opts.Assertion.IdentityProviderRef,
		}, nil
	}

	if a.opts.Assertion.Arg == "" {
		return nil, errors.Errorf("No assertion argument found")
	}

	ret := &assertionArgs{}

	assertion, err := parseAssertion(a.opts.Assertion.Arg)
	if err != nil {
		return nil, err
	}

	switch assertion.typ {
	case "k8s", "kubernetes":
		filePath := "/var/run/secrets/kubernetes.io/serviceaccount/token"
		tknBytes, err := os.ReadFile(filePath)
		if err != nil {
			return nil, err
		}
		ret.assertion = string(tknBytes)
		return ret, nil
	case "azure":
		var audience string
		if len(assertion.argMap) > 0 {
			audience = assertion.argMap["audience"]
		}
		ret.assertion, err = a.getAssertionAzure(ctx, audience)
		if err != nil {
			return nil, err
		}
		return ret, nil
	case "github-actions":
		var audience string
		if len(assertion.argMap) > 0 {
			audience = assertion.argMap["audience"]
		}
		ret.assertion, err = a.getAssertionGithubActions(ctx, audience)
		if err != nil {
			return nil, err
		}
		return ret, nil
	case "jwt":
		if len(assertion.argMap) == 0 {
			return nil, errors.Errorf("No JWT option")
		}

		if env, ok := assertion.argMap["env"]; ok {
			ret.assertion = os.Getenv(env)
			return ret, nil
		} else if filePath, ok := assertion.argMap["file"]; ok {
			b, err := os.ReadFile(filePath)
			if err != nil {
				return nil, err
			}
			ret.assertion = string(b)
			return ret, nil
		} else {
			return nil, errors.Errorf("Neither env nor file path is set for the jwt assertion option")
		}
	default:
		return nil, errors.Errorf("Unknown assertion type: %s", assertion.typ)
	}
}

type parseAssertionRes struct {
	typ                 string
	argMap              map[string]string
	identityProviderRef *metav1.ObjectReference
}

func parseAssertion(arg string) (*parseAssertionRes, error) {
	args := strings.SplitN(arg, ":", 3)
	if len(args) < 1 {
		return nil, errors.Errorf("Invalid assertion argument: %s", arg)
	}

	var hasArgsMap bool

	ret := &parseAssertionRes{}

	availableTypes := []string{"k8s", "kubernetes", "azure", "github-actions", "jwt"}

	if len(args) > 1 && slices.Contains(availableTypes, args[1]) {
		ret.typ = args[1]
		ret.identityProviderRef = func() *metav1.ObjectReference {
			if govalidator.IsUUIDv4(args[0]) {
				return &metav1.ObjectReference{
					Uid: args[0],
				}
			}
			return &metav1.ObjectReference{
				Name: args[0],
			}
		}()

		hasArgsMap = len(args) == 3
		if hasArgsMap && len(args[2]) > 0 {
			ret.argMap = getArgMap(args[2])
		}
	} else if slices.Contains(availableTypes, args[0]) {
		ret.typ = args[0]
		if _, opts, ok := strings.Cut(arg, ":"); ok {
			ret.argMap = getArgMap(opts)
		}
	} else {
		return nil, errors.Errorf("Could not get assertion type")
	}

	return ret, nil
}

func getArgMap(arg string) map[string]string {
	ret := make(map[string]string)
	if arg == "" {
		return ret
	}
	items := strings.Split(arg, ",")
	for _, itm := range items {
		keys := strings.SplitN(itm, "=", 2)
		if len(keys) != 2 {
			continue
		}
		ret[keys[0]] = keys[1]
	}

	return ret
}

func (a *authenticator) getAssertionAzure(ctx context.Context, aud string) (string, error) {
	const (
		metadataEndpoint   = "http://169.254.169.254/metadata/identity/oauth2/token"
		metadataAPIVersion = "2021-05-01"
		clientTimeout      = 10 * time.Second
	)

	type errorJSON struct {
		Error            string `json:"error"`
		ErrorDescription string `json:"error_description"`
	}

	type responseJSON struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		ExpiresIn    string `json:"expires_in"`
		ExpiresOn    string `json:"expires_on"`
		NotBefore    string `json:"not_before"`
		Resource     string `json:"resource"`
		TokenType    string `json:"token_type"`
	}

	if aud == "" {
		aud = a.domain
	}

	client := resty.New().SetTimeout(clientTimeout)

	var successResp responseJSON
	var errResp errorJSON

	resp, err := client.R().
		SetDebug(ldflags.IsDev()).
		SetContext(ctx).
		SetHeader("Metadata", "true").
		SetQueryParams(map[string]string{
			"api-version": metadataAPIVersion,
			"resource":    aud,
		}).
		SetResult(&successResp).
		SetError(&errResp).
		Get(metadataEndpoint)

	if err != nil {
		return "", errors.Errorf("Could not do HTTP request to Azure metadata url: %+v", err)
	}

	if resp.IsError() {
		return "", errors.Errorf("Could not get token from Azure metadata url: %s: %s",
			errResp.Error, errResp.ErrorDescription)
	}

	return successResp.AccessToken, nil
}

func (a *authenticator) getAssertionGithubActions(ctx context.Context, aud string) (string, error) {
	if aud == "" {
		aud = fmt.Sprintf("https://%s", a.domain)
	}

	reqToken := os.Getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
	if reqToken == "" {
		return "", errors.Errorf("Could not find Github Actions request token")
	}

	requestURL := os.Getenv("ACTIONS_ID_TOKEN_REQUEST_URL")
	if requestURL == "" {
		return "", errors.Errorf("Could not find Github Actions request URL")
	}

	type responseJSON struct {
		Value string `json:"value"`
	}

	client := resty.New().SetTimeout(10 * time.Second)

	var successResp responseJSON

	resp, err := client.R().
		SetDebug(ldflags.IsDev()).
		SetContext(ctx).
		SetAuthToken(reqToken).
		SetHeader("Content-Type", "application/json").
		SetQueryParam("audience", aud).
		SetResult(&successResp).
		Get(requestURL)

	if err != nil {
		return "", errors.Errorf("Could not do HTTP request to Github Actions API: %+v", err)
	}

	if resp.IsError() {
		return "", errors.Errorf("Could not call GitHub Actions API: %d - %s", resp.StatusCode(), resp.String())
	}

	return successResp.Value, nil
}
