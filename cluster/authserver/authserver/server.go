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
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-webauthn/webauthn/metadata"
	"github.com/go-webauthn/webauthn/metadata/providers/memory"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/octelium/octelium/apis/main/authv1"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/authserver/authserver/authncache"
	"github.com/octelium/octelium/cluster/authserver/authserver/providers/github"
	"github.com/octelium/octelium/cluster/authserver/authserver/providers/oidc"
	"github.com/octelium/octelium/cluster/authserver/authserver/providers/oidcassertion"
	"github.com/octelium/octelium/cluster/authserver/authserver/providers/saml"
	"github.com/octelium/octelium/cluster/authserver/authserver/providers/utils"
	"github.com/octelium/octelium/cluster/common/authevents"
	"github.com/octelium/octelium/cluster/common/cache"
	"github.com/octelium/octelium/cluster/common/ccctl"
	"github.com/octelium/octelium/cluster/common/celengine"
	"github.com/octelium/octelium/cluster/common/commoninit"
	"github.com/octelium/octelium/cluster/common/geoipctl"
	"github.com/octelium/octelium/cluster/common/healthcheck"
	"github.com/octelium/octelium/cluster/common/identityassertion"
	"github.com/octelium/octelium/cluster/common/jwkctl"
	"github.com/octelium/octelium/cluster/common/octeliumc"
	"github.com/octelium/octelium/cluster/common/urscsrv"
	"github.com/octelium/octelium/cluster/common/vutils"
	"github.com/octelium/octelium/cluster/common/watchers"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/octelium/octelium/pkg/utils/ldflags"
	"github.com/pkg/errors"
	"go.uber.org/zap"
	"google.golang.org/grpc"
	"google.golang.org/grpc/keepalive"
)

type server struct {
	rootURL    string
	domain     string
	authDomain string

	octeliumC octeliumc.ClientInterface

	genCache *cache.Cache[string, any]

	indexPageC    atomic.Pointer[indexPage]
	loggedInPageC atomic.Pointer[indexPage]

	webProvidersC struct {
		sync.RWMutex
		connectors []utils.Provider
	}

	assertionProvidersC struct {
		sync.RWMutex
		connectors []utils.Provider
	}

	jwkCtl *jwkctl.Controller
	ccCtl  *ccctl.Controller

	identityAssertionCtl *identityassertion.Controller

	celEngine *celengine.CELEngine

	passkeyCtl  *webauthn.WebAuthn
	authnCache  *authncache.Cache
	mdsProvider metadata.Provider

	geoipCtl *geoipctl.Controller

	authEvents *authevents.Publisher

	providersC struct {
		sync.Mutex
		requested atomic.Uint64
		applied   uint64
	}

	failingProviders atomic.Int64

	grpcSrv *grpc.Server
	httpSrv *http.Server
}

const (
	shutdownTimeout           = 10 * time.Second
	authEventsShutdownTimeout = 5 * time.Second
)

func (s *server) onClusterConfigUpdate(ctx context.Context, new, old *corev1.ClusterConfig) error {
	s.setTemplateGlobals(ctx, new)

	if err := s.setIndexPage(); err != nil {
		zap.L().Warn("Could not set index page", zap.Error(err))
	}

	if !pbutils.IsEqual(new.Spec.Authentication, old.Spec.Authentication) {
		if new.Spec.Authentication != nil && new.Spec.Authentication.Geolocation != nil &&
			new.Spec.Authentication.Geolocation.GetMmdb() != nil {
			if err := s.geoipCtl.Set(ctx, new.Spec.Authentication.Geolocation.GetMmdb()); err != nil {
				zap.L().Warn("Could not set geoipCtl", zap.Error(err))
			}
		}
	}

	return nil
}

func initServer(ctx context.Context,
	octeliumC octeliumc.ClientInterface,
	clusterCfg *corev1.ClusterConfig) (*server, error) {

	rootURL := fmt.Sprintf("https://%s", clusterCfg.Status.Domain)
	var err error

	ret := &server{

		rootURL:    rootURL,
		authDomain: clusterCfg.Status.Domain,
		domain:     clusterCfg.Status.Domain,

		octeliumC: octeliumC,

		genCache: cache.New[string, any](nil),
	}

	ret.ccCtl, err = ccctl.New(ctx, octeliumC, &ccctl.Opts{
		OnUpdate: ret.onClusterConfigUpdate,
	})
	if err != nil {
		return nil, err
	}

	jwkCtl, err := jwkctl.NewJWKController(ctx, octeliumC, nil)
	if err != nil {
		return nil, err
	}
	ret.jwkCtl = jwkCtl

	ret.identityAssertionCtl, err = identityassertion.NewController(ctx, octeliumC, &identityassertion.Opts{
		IsPublicMode: true,
	})
	if err != nil {
		return nil, err
	}

	ret.setTemplateGlobals(ctx, clusterCfg)

	if err := ret.setIdentityProviders(ctx); err != nil {
		return nil, err
	}

	ret.observeFailingProviders()

	watcherC := watchers.NewCoreV1(ret.octeliumC)

	if err := watcherC.IdentityProvider(ctx, nil,
		func(ctx context.Context, item *corev1.IdentityProvider) error {
			return ret.setIdentityProviders(ctx)
		},
		func(ctx context.Context, new, old *corev1.IdentityProvider) error {
			return ret.setIdentityProviders(ctx)
		},
		func(ctx context.Context, item *corev1.IdentityProvider) error {
			return ret.setIdentityProviders(ctx)
		},
	); err != nil {
		return nil, err
	}

	if err := watcherC.Secret(ctx, nil,
		func(ctx context.Context, item *corev1.Secret) error {
			if identityassertion.IsKeySecret(item) {
				return ret.identityAssertionCtl.OnAdd(ctx, item)
			}
			return ret.setIdentityProviders(ctx)
		},
		func(ctx context.Context, new, old *corev1.Secret) error {
			if identityassertion.IsKeySecret(new) {
				return ret.identityAssertionCtl.OnUpdate(ctx, new, old)
			}
			return ret.setIdentityProviders(ctx)
		},
		func(ctx context.Context, item *corev1.Secret) error {
			if identityassertion.IsKeySecret(item) {
				return ret.identityAssertionCtl.OnDelete(ctx, item)
			}
			return ret.setIdentityProviders(ctx)
		},
	); err != nil {
		return nil, err
	}

	if err := watcherC.Config(ctx, nil,
		func(ctx context.Context, item *corev1.Config) error {
			return ret.onConfigUpdate(ctx, item)
		},
		func(ctx context.Context, new, old *corev1.Config) error {
			return ret.onConfigUpdate(ctx, new)
		},
		func(ctx context.Context, item *corev1.Config) error {
			return ret.onConfigUpdate(ctx, item)
		},
	); err != nil {
		return nil, err
	}

	ret.celEngine, err = celengine.New(ctx, &celengine.Opts{})
	if err != nil {
		return nil, err
	}

	ret.passkeyCtl, err = webauthn.New(&webauthn.Config{
		RPDisplayName: "Octelium",
		RPID:          clusterCfg.Status.Domain,
		Debug:         ldflags.IsDev(),
		RPOrigins:     []string{fmt.Sprintf("https://%s", clusterCfg.Status.Domain)},
		Timeouts: webauthn.TimeoutsConfig{
			Login: webauthn.TimeoutConfig{
				Enforce:    true,
				Timeout:    60 * time.Second,
				TimeoutUVD: 60 * time.Second,
			},
			Registration: webauthn.TimeoutConfig{
				Enforce:    true,
				Timeout:    60 * time.Second,
				TimeoutUVD: 60 * time.Second,
			},
		},
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			UserVerification: protocol.VerificationRequired,
		},
	})
	if err != nil {
		return nil, err
	}

	ret.authnCache, err = authncache.NewCache()
	if err != nil {
		return nil, err
	}

	ret.mdsProvider, err = newInMemoryMDSProvider(ctx)
	if err != nil {
		zap.L().Warn("Could not create in-memory MDS provider", zap.Error(err))
		ret.mdsProvider = nil
	}

	ret.geoipCtl, err = geoipctl.New(ctx, &geoipctl.Opts{
		OcteliumC: octeliumC,
	})
	if err != nil {
		return nil, err
	}
	if clusterCfg.Spec.Authentication != nil &&
		clusterCfg.Spec.Authentication.Geolocation != nil &&
		clusterCfg.Spec.Authentication.Geolocation.GetMmdb() != nil {
		if err := ret.geoipCtl.Set(ctx, clusterCfg.Spec.Authentication.Geolocation.GetMmdb()); err != nil {
			zap.L().Warn("Could not set geoipCtl", zap.Error(err))
		}
	}

	ret.authEvents = authevents.NewPublisher(&authevents.PublisherOpts{
		OcteliumC: octeliumC,
		GeoIPCtl:  ret.geoipCtl,
	})

	zap.L().Debug("initializing authServer completed")

	return ret, nil
}

func (s *server) setTemplateGlobals(ctx context.Context, clusterCfg *corev1.ClusterConfig) {
	t := &templateGlobals{
		Cluster: templateGlobalsCluster{
			Domain: clusterCfg.Status.Domain,
		},
	}

	if icon := s.getLoginIcon(ctx, clusterCfg); icon != "" {
		t.Login = &templateGlobalsLogin{
			Icon: icon,
		}
	}

	s.genCache.Set("template-globals", t)
}

func (s *server) getTemplateGlobals() *templateGlobals {
	val, found := cache.GetAs[*templateGlobals](s.genCache, "template-globals")
	if !found {
		return nil
	}

	return val
}

func (s *server) setIdentityProviders(ctx context.Context) error {
	requested := s.providersC.requested.Add(1)

	s.providersC.Lock()
	defer s.providersC.Unlock()

	if s.providersC.applied >= requested {
		return nil
	}

	latest := s.providersC.requested.Load()
	if err := s.doSetIdentityProviders(ctx); err != nil {
		return err
	}
	s.providersC.applied = latest

	return nil
}

func (s *server) doSetIdentityProviders(ctx context.Context) error {

	clusterCfg, err := s.octeliumC.CoreV1Utils().GetClusterConfig(ctx)
	if err != nil {
		return err
	}

	identityProviders, err := s.octeliumC.CoreC().ListIdentityProvider(ctx, &rmetav1.ListOptions{})
	if err != nil {
		return err
	}

	zap.L().Debug("Resetting the Identity Provider list")

	webProvidersConnectors := []utils.Provider{}
	assertionProvidersConnectors := []utils.Provider{}

	doAddWeb := func(idp *corev1.IdentityProvider) error {
		var c utils.Provider
		var err error

		switch idp.Spec.Type.(type) {
		case *corev1.IdentityProvider_Spec_Github_:
			c, err = github.NewConnector(ctx, &utils.ProviderOpts{
				OcteliumC:     s.octeliumC,
				Provider:      idp,
				ClusterConfig: clusterCfg,
				CELEngine:     s.celEngine,
			})
			if err != nil {
				return err
			}
		case *corev1.IdentityProvider_Spec_Oidc:
			c, err = oidc.NewConnector(ctx, &utils.ProviderOpts{
				OcteliumC:     s.octeliumC,
				Provider:      idp,
				ClusterConfig: clusterCfg,
				CELEngine:     s.celEngine,
			})
			if err != nil {
				return err
			}
		case *corev1.IdentityProvider_Spec_Saml:
			c, err = saml.NewConnector(ctx, &utils.ProviderOpts{
				OcteliumC:     s.octeliumC,
				Provider:      idp,
				ClusterConfig: clusterCfg,
				CELEngine:     s.celEngine,
			})
			if err != nil {
				return err
			}

		default:
			return nil
		}

		webProvidersConnectors = append(webProvidersConnectors, c)
		zap.L().Debug("Added web IdentityProvider", zap.String("name", c.Name()))
		return nil
	}

	doAddOIDCIdentityToken := func(idp *corev1.IdentityProvider) error {
		switch idp.Spec.Type.(type) {
		case *corev1.IdentityProvider_Spec_OidcIdentityToken:
			c, err := oidcassertion.NewConnector(ctx, &utils.ProviderOpts{
				OcteliumC:     s.octeliumC,
				Provider:      idp,
				ClusterConfig: clusterCfg,
				CELEngine:     s.celEngine,
			})
			if err != nil {
				return err
			}
			assertionProvidersConnectors = append(assertionProvidersConnectors, c)
			zap.L().Debug("Added assertion IdentityProvider", zap.String("name", c.Name()))
		}

		return nil
	}

	var failing int64

	for _, idp := range identityProviders.Items {
		if err := doAddWeb(idp); err != nil {
			zap.L().Warn("Could not add web IdentityProvider",
				zap.Any("idp", idp), zap.Error(err))
			if !idp.Spec.IsDisabled {
				failing++
			}
		}
	}

	for _, idp := range identityProviders.Items {
		if err := doAddOIDCIdentityToken(idp); err != nil {
			zap.L().Warn("Could not add OIDCIdentityToken IdentityProvider",
				zap.Any("idp", idp), zap.Error(err))
			if !idp.Spec.IsDisabled {
				failing++
			}
		}
	}

	s.failingProviders.Store(failing)

	zap.L().Debug("Successfully set the Identity Provider list")

	s.webProvidersC.Lock()
	s.webProvidersC.connectors = webProvidersConnectors
	s.webProvidersC.Unlock()

	s.assertionProvidersC.Lock()
	s.assertionProvidersC.connectors = assertionProvidersConnectors
	s.assertionProvidersC.Unlock()

	if err := s.setIndexPage(); err != nil {
		return err
	}

	return nil
}

func (s *server) run(ctx context.Context, grpcMode bool) error {
	if err := s.jwkCtl.Run(ctx); err != nil {
		return err
	}

	if err := s.ccCtl.Run(ctx); err != nil {
		return err
	}

	if err := s.geoipCtl.Run(ctx); err != nil {
		return err
	}

	s.identityAssertionCtl.Run(ctx)

	s.authEvents.Run(context.WithoutCancel(ctx))

	if err := watchers.NewCoreV1(s.octeliumC).Authenticator(ctx, nil,
		func(ctx context.Context, item *corev1.Authenticator) error {
			return s.authnCache.SetAuthenticator(item)
		},
		func(ctx context.Context, new, old *corev1.Authenticator) error {
			return s.authnCache.SetAuthenticator(new)
		},
		func(ctx context.Context, item *corev1.Authenticator) error {
			return s.authnCache.DeleteAuthenticator(item)
		}); err != nil {
		return err
	}

	if grpcMode {
		authSrv := &authMainSvc{
			s: s,
		}

		s.grpcSrv = grpc.NewServer(
			grpc.MaxConcurrentStreams(1000),
			grpc.ConnectionTimeout(10*time.Second),
			grpc.MaxRecvMsgSize(200*1024),
			grpc.MaxHeaderListSize(64*1024),
			grpc.ReadBufferSize(32*1024),
			grpc.KeepaliveParams(keepalive.ServerParameters{
				MaxConnectionIdle:     5 * time.Minute,
				MaxConnectionAge:      30 * time.Minute,
				MaxConnectionAgeGrace: 30 * time.Second,
				Time:                  2 * time.Minute,
				Timeout:               20 * time.Second,
			}),
			grpc.UnaryInterceptor(s.unaryServerInterceptor),
		)
		authv1.RegisterMainServiceServer(s.grpcSrv, authSrv)

		lisGRPC, err := net.Listen("tcp", vutils.ManagedServiceAddr)
		if err != nil {
			return err
		}

		go func() {
			zap.L().Debug("running auth gRPC server...")
			if err := s.grpcSrv.Serve(lisGRPC); err != nil {
				zap.L().Info("gRPC server closed", zap.Error(err))
			}
		}()
	} else {

		mux := http.NewServeMux()

		mux.HandleFunc("GET /", s.handleLogin)
		mux.HandleFunc("GET /login", s.handleLogin)

		mux.HandleFunc("POST /begin", s.handleAuth)
		mux.HandleFunc("GET /callback", s.handleAuthCallback)
		mux.HandleFunc("POST /callback", s.handleAuthCallback)
		mux.HandleFunc("GET /callback/success", s.handleAuthSuccess)
		mux.HandleFunc("GET /callback/success/approval", s.handleClientApproval)
		mux.HandleFunc("POST /callback/success/approval", s.handleClientApprovalDecision)
		mux.HandleFunc("POST /oauth2/token", s.handleOAuth2Token)

		mux.HandleFunc("GET /.well-known/oauth-authorization-server", s.handleOAuth2Metadata)
		mux.HandleFunc("GET "+identityassertion.JWKSPath, s.handleJWKS)

		mux.Handle("GET /assets/{file}", s.handleStatic())

		mux.HandleFunc("GET /authenticators/authenticate", s.handleAuthenticatorAuthenticate)
		mux.HandleFunc("GET /authenticators/register", s.handleAuthenticatorRegister)
		mux.HandleFunc("GET /authenticators", s.handleAuthenticatorList)
		mux.HandleFunc("GET /denied", s.handleDenied)

		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {

			if r.Method == http.MethodGet {
				s.redirectToLogin(w, r)
			} else {
				http.NotFound(w, r)
			}
		})

		s.httpSrv = &http.Server{
			Handler:      countPanics(mux),
			Addr:         vutils.ManagedServiceAddr,
			WriteTimeout: 15 * time.Second,
			ReadTimeout:  15 * time.Second,

			ReadHeaderTimeout: 5 * time.Second,
			IdleTimeout:       60 * time.Second,
			MaxHeaderBytes:    32 * 1024,
		}

		go func() {
			if err := s.httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				zap.L().Error("AuthServer HTTP server exited", zap.Error(err))
			}
		}()
	}

	return nil
}

func Run(ctx context.Context, grpcMode bool) error {
	octeliumC, err := octeliumc.NewClient(ctx)
	if err != nil {
		return err
	}

	if err := commoninit.Run(ctx, nil); err != nil {
		return err
	}

	clusterCfg, err := octeliumC.CoreV1Utils().GetClusterConfig(ctx)
	if err != nil {
		return err
	}

	s, err := initServer(ctx, octeliumC, clusterCfg)
	if err != nil {
		return err
	}

	if err := s.run(ctx, grpcMode); err != nil {
		return err
	}

	healthcheck.Run(vutils.HealthCheckPortManagedService)
	zap.L().Info("AuthServer is now running...")
	<-ctx.Done()

	s.shutdown()

	return nil
}

func (s *server) shutdown() {
	zap.L().Debug("Shutting down AuthServer")

	if s.httpSrv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()

		if err := s.httpSrv.Shutdown(ctx); err != nil {
			zap.L().Warn("Could not gracefully shut down the HTTP server", zap.Error(err))
		}
	}

	if s.grpcSrv != nil {
		stoppedCh := make(chan struct{})
		go func() {
			s.grpcSrv.GracefulStop()
			close(stoppedCh)
		}()

		select {
		case <-stoppedCh:
		case <-time.After(shutdownTimeout):
			zap.L().Warn("Could not gracefully stop the gRPC server. Forcing a stop")
			s.grpcSrv.Stop()
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), authEventsShutdownTimeout)
	defer cancel()

	s.authEvents.Shutdown(ctx)

	zap.L().Debug("AuthServer shutdown completed")
}

func (s *server) getWebProviderFromUID(uid string) (utils.Provider, error) {
	s.webProvidersC.RLock()
	defer s.webProvidersC.RUnlock()
	for _, itm := range s.webProvidersC.connectors {
		idp := itm.Provider()
		if idp.Metadata.Uid != uid {
			continue
		}

		if idp.Spec.IsDisabled {
			return nil, s.errPermissionDenied("IdentityProvider is disabled")
		}

		if idp.Status.IsLocked {
			return nil, s.errPermissionDenied("IdentityProvider is locked")
		}

		switch idp.Status.Type {
		case corev1.IdentityProvider_Status_GITHUB,
			corev1.IdentityProvider_Status_OIDC,
			corev1.IdentityProvider_Status_SAML:
		default:
			return nil, s.errPermissionDenied("This is not a web IdentityProvider")
		}

		return itm, nil
	}

	return nil, errors.Errorf("Could not find IdentityProvider: %s in the cached list", uid)
}

func (s *server) getAssertionProviderFromName(name string) (utils.Provider, error) {
	s.assertionProvidersC.RLock()
	defer s.assertionProvidersC.RUnlock()
	for _, itm := range s.assertionProvidersC.connectors {
		if itm.Name() == name {
			if itm.Provider().Spec.IsDisabled {
				return nil, s.errPermissionDenied("IdentityProvider is disabled")
			}

			if itm.Provider().Status.IsLocked {
				return nil, s.errPermissionDenied("IdentityProvider is locked")
			}

			return itm, nil
		}
	}

	return nil, errors.Errorf("Could not find IdentityProvider: %s in the cached list", name)
}

func (s *server) getAssertionProviderFromAssertion(assertion string) (utils.Provider, error) {
	s.assertionProvidersC.RLock()
	defer s.assertionProvidersC.RUnlock()
	for _, itm := range s.assertionProvidersC.connectors {
		idp := itm.Provider()

		if idp.Spec.IsDisabled {
			continue
		}

		if idp.Status.IsLocked {
			continue
		}

		if utils.IsAssertionIssuerForIdentityProvider(idp, assertion) {
			return itm, nil
		}
	}

	return nil, errors.Errorf("Could not find IdentityProvider for assertion")
}

func (s *server) checkMaxSessionsPerUser(ctx context.Context, usr *corev1.User, cc *corev1.ClusterConfig) error {
	var maxSess uint32
	if usr.Spec.Session != nil && usr.Spec.Session.MaxPerUser > 0 {
		maxSess = usr.Spec.Session.MaxPerUser
	} else {
		switch usr.Spec.Type {
		case corev1.User_Spec_HUMAN:
			if cc.Spec.Session != nil && cc.Spec.Session.Human != nil && cc.Spec.Session.Human.MaxPerUser > 0 {
				maxSess = cc.Spec.Session.Human.MaxPerUser
			} else {
				maxSess = 16
			}
		case corev1.User_Spec_WORKLOAD, corev1.User_Spec_TYPE_UNKNOWN:
			if cc.Spec.Session != nil && cc.Spec.Session.Workload != nil && cc.Spec.Session.Workload.MaxPerUser > 0 {
				maxSess = cc.Spec.Session.Workload.MaxPerUser
			} else {
				maxSess = 128
			}
		}
	}

	if maxSess > 10000 {
		maxSess = 10000
	}

	sessList, err := s.octeliumC.CoreC().ListSession(ctx, urscsrv.FilterByUser(usr))
	if err != nil {
		authevents.GetAttempt(ctx).SetReason(authevents.ReasonInternalError)
		return s.errInternalErr(err)
	}
	if sessList.GetListResponseMeta().GetTotalCount() >= maxSess {
		authevents.GetAttempt(ctx).SetReason(authevents.ReasonLimitExceeded)
		return s.errPermissionDenied("Session per User limit exceeded")
	}

	return nil
}

func GetAuthGRPCServer(ctx context.Context, octeliumC octeliumc.ClientInterface) (authv1.MainServiceServer, error) {
	cc, err := octeliumC.CoreV1Utils().GetClusterConfig(ctx)
	if err != nil {
		return nil, err
	}
	s, err := initServer(ctx, octeliumC, cc)
	if err != nil {
		return nil, err
	}
	authSrv := &authMainSvc{
		s: s,
	}
	return authSrv, nil
}

func newInMemoryMDSProvider(ctx context.Context) (metadata.Provider, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, metadata.ProductionMDSURL, nil)
	if err != nil {
		return nil, err
	}

	client := &http.Client{
		Timeout: 30 * time.Second,
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil, errors.Errorf("could not fetch FIDO MDS metadata: unexpected status code: %d", resp.StatusCode)
	}

	return newInMemoryMDSProviderFromReader(resp.Body)
}

func newInMemoryMDSProviderFromReader(r io.Reader) (metadata.Provider, error) {
	decoder, err := metadata.NewDecoder(metadata.WithIgnoreEntryParsingErrors())
	if err != nil {
		return nil, err
	}

	payload, err := decoder.Decode(r)
	if err != nil {
		return nil, err
	}

	mds, err := decoder.Parse(payload)
	if err != nil {
		return nil, err
	}

	return memory.New(
		memory.WithMetadata(mds.ToMap()),
		memory.WithValidateEntry(true),
		memory.WithValidateEntryPermitZeroAAGUID(false),
		memory.WithValidateTrustAnchor(true),
		memory.WithValidateStatus(true),
	)
}
