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
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/common/octeliumc"
	"github.com/pkg/errors"
	"go.uber.org/zap"
)

const resyncInterval = 5 * time.Minute

type Opts struct {
	IsPublicMode bool
}

type Controller struct {
	octeliumC octeliumc.ClientInterface
	opts      *Opts
	domain    string
	issuer    string

	mu   sync.RWMutex
	keys map[string]*key
	gen  uint64
}

func NewController(ctx context.Context, octeliumC octeliumc.ClientInterface, o *Opts) (*Controller, error) {
	if o == nil {
		o = &Opts{}
	}

	cc, err := octeliumC.CoreV1Utils().GetClusterConfig(ctx)
	if err != nil {
		return nil, err
	}

	ret := &Controller{
		octeliumC: octeliumC,
		opts:      o,
		domain:    cc.Status.Domain,
		issuer:    GetIssuer(cc.Status.Domain),
		keys:      make(map[string]*key),
	}

	secrets, err := ListKeySecrets(ctx, octeliumC)
	if err != nil {
		return nil, err
	}

	ret.setKeys(secrets, 0)

	return ret, nil
}

func ListKeySecrets(ctx context.Context, octeliumC octeliumc.ClientInterface) ([]*corev1.Secret, error) {
	secrets, err := octeliumC.CoreC().ListSecret(ctx, &rmetav1.ListOptions{
		SystemLabels: map[string]string{
			KeySecretLabel: "true",
		},
	})
	if err != nil {
		return nil, err
	}

	return secrets.Items, nil
}

func (c *Controller) Run(ctx context.Context) {
	go c.runResync(ctx)
}

func (c *Controller) OnAdd(ctx context.Context, secret *corev1.Secret) error {
	return c.setKey(secret)
}

func (c *Controller) OnUpdate(ctx context.Context, new, old *corev1.Secret) error {
	return c.setKey(new)
}

func (c *Controller) OnDelete(ctx context.Context, secret *corev1.Secret) error {
	return c.deleteKey(secret)
}

func (c *Controller) runResync(ctx context.Context) {
	tickerCh := time.NewTicker(resyncInterval)
	defer tickerCh.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-tickerCh.C:
			c.mu.RLock()
			gen := c.gen
			c.mu.RUnlock()

			secrets, err := ListKeySecrets(ctx, c.octeliumC)
			if err != nil {
				zap.L().Warn("Could not list the identity assertion key Secrets", zap.Error(err))
				continue
			}

			c.setKeys(secrets, gen)
		}
	}
}

func (c *Controller) setKeys(secrets []*corev1.Secret, gen uint64) {
	keys := make(map[string]*key, len(secrets))
	for _, secret := range secrets {
		k, err := parseKeySecret(secret, c.opts.IsPublicMode)
		if err != nil {
			zap.L().Warn("Could not parse the identity assertion key Secret",
				zap.String("name", secret.GetMetadata().GetName()), zap.Error(err))
			continue
		}
		keys[k.uid] = k
	}

	c.mu.Lock()
	if c.gen == gen {
		c.keys = keys
	}
	c.mu.Unlock()
}

func (c *Controller) setKey(secret *corev1.Secret) error {
	if !IsKeySecret(secret) {
		return nil
	}

	k, err := parseKeySecret(secret, c.opts.IsPublicMode)
	if err != nil {
		return err
	}

	c.mu.Lock()
	c.keys[k.uid] = k
	c.gen++
	c.mu.Unlock()

	return nil
}

func (c *Controller) deleteKey(secret *corev1.Secret) error {
	if !IsKeySecret(secret) {
		return nil
	}

	c.mu.Lock()
	delete(c.keys, secret.Metadata.Uid)
	c.gen++
	c.mu.Unlock()

	return nil
}

func (c *Controller) getSortedKeys() []*key {
	c.mu.RLock()
	ret := make([]*key, 0, len(c.keys))
	for _, k := range c.keys {
		ret = append(ret, k)
	}
	c.mu.RUnlock()

	slices.SortFunc(ret, func(a, b *key) int {
		if cmp := b.createdAt.Compare(a.createdAt); cmp != 0 {
			return cmp
		}
		return strings.Compare(a.kid, b.kid)
	})

	return ret
}

func (c *Controller) getSigningKey(now time.Time) (*key, error) {
	keys := c.getSortedKeys()
	if len(keys) < 1 {
		return nil, errors.Errorf("Could not find an identity assertion key")
	}

	for _, k := range keys {
		if !now.Before(k.createdAt.Add(KeyActivationDelay)) {
			return k, nil
		}
	}

	return keys[len(keys)-1], nil
}

func (c *Controller) GetIssuer() string {
	return c.issuer
}

func (c *Controller) GetAudience(svc *corev1.Service) string {
	return GetAudience(svc, c.domain)
}

type IssueRequest struct {
	Subject   string
	Audience  string
	IssuedAt  time.Time
	ExpiresAt time.Time
	Email     string
	Groups    []string
	Claims    map[string]any
}

func (c *Controller) Issue(req *IssueRequest) (string, error) {
	if c.opts.IsPublicMode {
		return "", errors.Errorf("Cannot issue identity assertions in public mode")
	}

	if req.Subject == "" {
		return "", errors.Errorf("Empty subject")
	}
	if req.Audience == "" {
		return "", errors.Errorf("Empty audience")
	}
	if !req.ExpiresAt.After(req.IssuedAt) {
		return "", errors.Errorf("The identity assertion expires before it is issued")
	}

	payload := make(map[string]any, len(req.Claims)+7)
	for name, val := range req.Claims {
		if IsReservedClaim(name) {
			return "", errors.Errorf("Reserved claim name: %s", name)
		}
		payload[name] = val
	}

	payload["iss"] = c.issuer
	payload["sub"] = req.Subject
	payload["aud"] = req.Audience
	payload["iat"] = req.IssuedAt.Unix()
	payload["exp"] = req.ExpiresAt.Unix()

	if req.Email != "" {
		payload["email"] = req.Email
	}

	if req.Groups != nil {
		payload["groups"] = req.Groups
	}

	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return "", errors.Errorf("Could not marshal the identity assertion claims: %+v", err)
	}

	k, err := c.getSigningKey(req.IssuedAt)
	if err != nil {
		return "", err
	}

	if k.signer == nil {
		return "", errors.Errorf("No identity assertion signing key available")
	}

	jws, err := k.signer.Sign(payloadBytes)
	if err != nil {
		return "", err
	}

	ret, err := jws.CompactSerialize()
	if err != nil {
		return "", err
	}

	if len(ret) > MaxTokenLen {
		return "", errors.Errorf("The identity assertion is too large: %d bytes", len(ret))
	}

	return ret, nil
}

func (c *Controller) GetJWKS() ([]byte, error) {
	keys := c.getSortedKeys()
	if len(keys) < 1 {
		return nil, errors.Errorf("Could not find an identity assertion key")
	}

	jwks := jose.JSONWebKeySet{
		Keys: make([]jose.JSONWebKey, 0, len(keys)),
	}

	for _, k := range keys {
		jwks.Keys = append(jwks.Keys, jose.JSONWebKey{
			Key:       k.publicKey,
			KeyID:     k.kid,
			Algorithm: string(Algorithm),
			Use:       "sig",
		})
	}

	return json.Marshal(jwks)
}
