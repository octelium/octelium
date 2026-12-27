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

package upstreamhealth

import (
	"context"
	"math/rand/v2"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/common/rscutils"
	"github.com/octelium/octelium/cluster/vigil/vigil/metricutils"
	"github.com/octelium/octelium/cluster/vigil/vigil/secretman"
	"go.uber.org/zap"
)

const (
	maxTargets          = 64
	maxConcurrentChecks = 16
	maxResultCount      = 1 << 16
)

type State int32

const (
	StateUnknown State = iota
	StateHealthy
	StateUnhealthy
)

func (s State) String() string {
	switch s {
	case StateHealthy:
		return "HEALTHY"
	case StateUnhealthy:
		return "UNHEALTHY"
	default:
		return "UNKNOWN"
	}
}

type Opts struct {
	SecretMan *secretman.SecretManager
	Domain    string
}

type Checker struct {
	ctx       context.Context
	cancelFn  context.CancelFunc
	secretMan *secretman.SecretManager
	domain    string
	sem       chan struct{}
	wg        sync.WaitGroup

	mu       sync.Mutex
	targets  map[string]*target
	isClosed bool

	snapshot atomic.Pointer[snapshot]
}

type endpointKey struct {
	url  string
	user string
}

type snapshot struct {
	configs map[string]map[endpointKey]*target
}

type target struct {
	fingerprint string
	state       atomic.Int32
	spec        atomic.Pointer[targetSpec]
	cancelFn    context.CancelFunc
	done        chan struct{}

	successes uint32
	failures  uint32
}

type targetSpec struct {
	svc         *corev1.Service
	cfg         *corev1.Service_Spec_Config
	endpoint    *corev1.Service_Spec_Config_Upstream_Loadbalance_Endpoint
	healthCheck *corev1.Service_Spec_Config_HTTP_HealthCheck
	configNames []string
}

func New(ctx context.Context, opts *Opts) *Checker {
	ctx, cancelFn := context.WithCancel(ctx)

	ret := &Checker{
		ctx:       ctx,
		cancelFn:  cancelFn,
		secretMan: opts.SecretMan,
		domain:    opts.Domain,
		sem:       make(chan struct{}, maxConcurrentChecks),
		targets:   make(map[string]*target),
	}
	ret.snapshot.Store(&snapshot{})

	metrics.UpstreamEndpointUnhealthyCount.Observe(ret.observeUnhealthyCount)

	return ret
}

func (c *Checker) Reconcile(svc *corev1.Service) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.isClosed {
		return
	}

	specs := make(map[string]*targetSpec)
	configs := make(map[string]map[endpointKey]string)

	for _, itm := range rscutils.GetHealthCheckTargets(svc) {
		spec, ok := specs[itm.Fingerprint]
		if !ok {
			if len(specs) >= maxTargets {
				zap.L().Warn("Too many health checked upstream endpoints. Skipping the endpoint",
					zap.String("config", itm.ConfigName),
					zap.String("endpoint", getEndpointLogURL(itm.Endpoint)))
				continue
			}

			spec = &targetSpec{
				svc:         svc,
				cfg:         itm.Config,
				endpoint:    itm.Endpoint,
				healthCheck: itm.HealthCheck,
			}
			specs[itm.Fingerprint] = spec
		}

		if !slices.Contains(spec.configNames, itm.ConfigName) {
			spec.configNames = append(spec.configNames, itm.ConfigName)
		}

		if configs[itm.ConfigName] == nil {
			configs[itm.ConfigName] = make(map[endpointKey]string)
		}
		configs[itm.ConfigName][endpointKey{
			url:  itm.Endpoint.Url,
			user: itm.Endpoint.User,
		}] = itm.Fingerprint
	}

	targets := make(map[string]*target, len(specs))
	for fingerprint, spec := range specs {
		if t, ok := c.targets[fingerprint]; ok {
			t.spec.Store(spec)
			targets[fingerprint] = t
		} else {
			targets[fingerprint] = c.startTarget(fingerprint, spec)
		}
	}

	for fingerprint, t := range c.targets {
		if _, ok := targets[fingerprint]; !ok {
			t.cancelFn()
		}
	}

	c.targets = targets

	snap := &snapshot{
		configs: make(map[string]map[endpointKey]*target, len(configs)),
	}
	for name, endpoints := range configs {
		snap.configs[name] = make(map[endpointKey]*target, len(endpoints))
		for key, fingerprint := range endpoints {
			snap.configs[name][key] = targets[fingerprint]
		}
	}

	c.snapshot.Store(snap)
}

func (c *Checker) IsHealthy(configName string,
	endpoint *corev1.Service_Spec_Config_Upstream_Loadbalance_Endpoint) bool {
	return c.GetState(configName, endpoint) != StateUnhealthy
}

func (c *Checker) GetState(configName string,
	endpoint *corev1.Service_Spec_Config_Upstream_Loadbalance_Endpoint) State {
	if endpoint == nil {
		return StateUnknown
	}

	t, ok := c.snapshot.Load().configs[configName][endpointKey{
		url:  endpoint.Url,
		user: endpoint.User,
	}]
	if !ok {
		return StateUnknown
	}

	return State(t.state.Load())
}

func (c *Checker) Close() {
	c.mu.Lock()
	if c.isClosed {
		c.mu.Unlock()
		return
	}

	c.isClosed = true
	c.cancelFn()
	c.targets = make(map[string]*target)
	c.snapshot.Store(&snapshot{})
	c.mu.Unlock()

	c.wg.Wait()
}

func (c *Checker) observeUnhealthyCount(observe metrics.ObserveFn[int64]) {
	c.mu.Lock()
	defer c.mu.Unlock()

	var svc *corev1.Service
	var count int64
	for _, t := range c.targets {
		svc = t.spec.Load().svc
		if State(t.state.Load()) == StateUnhealthy {
			count++
		}
	}

	if svc != nil {
		observe(count, metricutils.GetServiceAttributes(svc)...)
	}
}

func (c *Checker) startTarget(fingerprint string, spec *targetSpec) *target {
	ctx, cancelFn := context.WithCancel(c.ctx)

	ret := &target{
		fingerprint: fingerprint,
		cancelFn:    cancelFn,
		done:        make(chan struct{}),
	}
	ret.spec.Store(spec)

	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		defer close(ret.done)
		c.runTarget(ctx, ret)
	}()

	return ret
}

func (c *Checker) runTarget(ctx context.Context, t *target) {
	interval := rscutils.GetHealthCheckInterval(t.spec.Load().healthCheck)

	timer := time.NewTimer(getInitialDelay(interval))
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}

		c.check(ctx, t)

		timer.Reset(getJitteredInterval(interval))
	}
}

func (c *Checker) check(ctx context.Context, t *target) {
	select {
	case c.sem <- struct{}{}:
	case <-ctx.Done():
		return
	}

	spec := t.spec.Load()
	err := c.probe(ctx, spec)
	<-c.sem

	if ctx.Err() != nil {
		return
	}

	c.setResult(t, spec, err)
}

func (c *Checker) setResult(t *target, spec *targetSpec, err error) {
	isSuccess := err == nil

	if isSuccess {
		t.successes = min(t.successes+1, maxResultCount)
		t.failures = 0
	} else {
		t.failures = min(t.failures+1, maxResultCount)
		t.successes = 0
	}

	outcome := metrics.OutcomeSuccess
	if !isSuccess {
		outcome = metrics.OutcomeFailure
	}

	attrs := metricutils.GetServiceAttributes(spec.svc)
	for _, name := range spec.configNames {
		metrics.UpstreamHealthChecks.Add(context.Background(), 1,
			append(slices.Clone(attrs),
				metrics.AttrServiceConfig.String(name),
				metrics.AttrOutcome.String(outcome))...)
	}

	cur := State(t.state.Load())
	next := getNextState(cur, isSuccess, t.successes, t.failures,
		rscutils.GetHealthCheckSuccessThreshold(spec.healthCheck),
		rscutils.GetHealthCheckFailureThreshold(spec.healthCheck))
	if next == cur {
		if err != nil {
			zap.L().Debug("Upstream endpoint health check failed",
				zap.Strings("configs", spec.configNames),
				zap.String("endpoint", getEndpointLogURL(spec.endpoint)),
				zap.Error(err))
		}
		return
	}

	t.state.Store(int32(next))

	zap.L().Info("Upstream endpoint health state changed",
		zap.Strings("configs", spec.configNames),
		zap.String("endpoint", getEndpointLogURL(spec.endpoint)),
		zap.String("from", cur.String()),
		zap.String("to", next.String()),
		zap.Error(err))
}

func getNextState(cur State, isSuccess bool,
	successes, failures, successThreshold, failureThreshold uint32) State {
	switch cur {
	case StateHealthy:
		if !isSuccess && failures >= failureThreshold {
			return StateUnhealthy
		}
	case StateUnhealthy:
		if isSuccess && successes >= successThreshold {
			return StateHealthy
		}
	default:
		if isSuccess {
			return StateHealthy
		}
		return StateUnhealthy
	}

	return cur
}

func getInitialDelay(interval time.Duration) time.Duration {
	return rand.N(min(interval, time.Second))
}

func getJitteredInterval(interval time.Duration) time.Duration {
	return interval - interval/10 + rand.N(interval/5+1)
}
