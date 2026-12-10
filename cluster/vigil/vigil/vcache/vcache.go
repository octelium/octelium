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

package vcache

import (
	"context"
	"sync/atomic"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/cluster/common/rscutils"
	"github.com/octelium/octelium/pkg/common/pbutils"
)

type Cache struct {
	state atomic.Pointer[state]
}

type state struct {
	svc     *corev1.Service
	configs map[string]*corev1.Service_Spec_Config
}

func NewCache(ctx context.Context) (*Cache, error) {
	return &Cache{}, nil
}

func (c *Cache) SetService(svc *corev1.Service) {
	clone := pbutils.Clone(svc).(*corev1.Service)
	c.state.Store(&state{
		svc:     clone,
		configs: getNamedConfigs(clone),
	})
}

func (c *Cache) GetService() *corev1.Service {
	svc := c.GetServiceReadOnly()
	if svc == nil {
		return nil
	}
	return pbutils.Clone(svc).(*corev1.Service)
}

func (c *Cache) GetServiceReadOnly() *corev1.Service {
	st := c.state.Load()
	if st == nil {
		return nil
	}
	return st.svc
}

func (c *Cache) GetServiceConfig(svc *corev1.Service, name string) (*corev1.Service_Spec_Config, bool) {
	st := c.state.Load()
	if st == nil || svc == nil || st.svc != svc {
		return nil, false
	}

	switch name {
	case "", "default":
		return svc.Spec.Config, svc.Spec.Config != nil
	}

	cfg, ok := st.configs[name]
	return cfg, ok
}

func getNamedConfigs(svc *corev1.Service) map[string]*corev1.Service_Spec_Config {
	if svc.Spec == nil || svc.Spec.DynamicConfig == nil || len(svc.Spec.DynamicConfig.Configs) == 0 {
		return nil
	}

	ret := make(map[string]*corev1.Service_Spec_Config, len(svc.Spec.DynamicConfig.Configs))
	for _, cfg := range svc.Spec.DynamicConfig.Configs {
		if cfg == nil || cfg.Name == "" {
			continue
		}
		if _, ok := ret[cfg.Name]; ok {
			continue
		}
		ret[cfg.Name] = rscutils.GetMergedServiceConfig(cfg, svc)
	}

	return ret
}
