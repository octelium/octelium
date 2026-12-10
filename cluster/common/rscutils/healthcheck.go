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

package rscutils

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash"
	"slices"
	"time"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/pkg/apiutils/ucorev1"
	"github.com/octelium/octelium/pkg/apiutils/umetav1"
	"google.golang.org/protobuf/proto"
)

const (
	defaultHealthCheckInterval         = 10 * time.Second
	defaultHealthCheckTimeout          = 5 * time.Second
	defaultHealthCheckSuccessThreshold = 1
	defaultHealthCheckFailureThreshold = 3
)

type HealthCheckTarget struct {
	ConfigName  string
	Config      *corev1.Service_Spec_Config
	Endpoint    *corev1.Service_Spec_Config_Upstream_Loadbalance_Endpoint
	HealthCheck *corev1.Service_Spec_Config_HTTP_HealthCheck
	Fingerprint string
}

func GetServiceHealthCheck(svc *corev1.Service,
	cfg *corev1.Service_Spec_Config) *corev1.Service_Spec_Config_HTTP_HealthCheck {
	ret := getServiceHealthCheck(svc, cfg)
	if ret == nil || ret.IsDisabled || ret.Type == nil {
		return nil
	}

	return ret
}

func getServiceHealthCheck(svc *corev1.Service,
	cfg *corev1.Service_Spec_Config) *corev1.Service_Spec_Config_HTTP_HealthCheck {
	if svc == nil || svc.Spec == nil {
		return nil
	}

	switch svc.Spec.Mode {
	case corev1.Service_Spec_HTTP, corev1.Service_Spec_WEB, corev1.Service_Spec_GRPC:
		return cfg.GetHttp().GetHealthCheck()
	case corev1.Service_Spec_LLM:
		return cfg.GetLlm().GetHealthCheck()
	default:
		return nil
	}
}

func IsServiceHealthCheckInherited(svc *corev1.Service, cfg *corev1.Service_Spec_Config) bool {
	if cfg == nil || cfg.Parent == "" || getServiceHealthCheck(svc, cfg) != nil {
		return false
	}

	return GetServiceHealthCheck(svc, GetMergedServiceConfig(cfg, svc)) != nil
}

func GetHealthCheckInterval(healthCheck *corev1.Service_Spec_Config_HTTP_HealthCheck) time.Duration {
	if ret := umetav1.ToDuration(healthCheck.GetInterval()).ToGo(); ret > 0 {
		return ret
	}

	return defaultHealthCheckInterval
}

func GetHealthCheckTimeout(healthCheck *corev1.Service_Spec_Config_HTTP_HealthCheck) time.Duration {
	if ret := umetav1.ToDuration(healthCheck.GetTimeout()).ToGo(); ret > 0 {
		return ret
	}

	return min(defaultHealthCheckTimeout, GetHealthCheckInterval(healthCheck)/2)
}

func GetHealthCheckSuccessThreshold(healthCheck *corev1.Service_Spec_Config_HTTP_HealthCheck) uint32 {
	if ret := healthCheck.GetSuccessThreshold(); ret > 0 {
		return ret
	}

	return defaultHealthCheckSuccessThreshold
}

func GetHealthCheckFailureThreshold(healthCheck *corev1.Service_Spec_Config_HTTP_HealthCheck) uint32 {
	if ret := healthCheck.GetFailureThreshold(); ret > 0 {
		return ret
	}

	return defaultHealthCheckFailureThreshold
}

func GetHealthCheckTargets(svc *corev1.Service) []*HealthCheckTarget {
	if svc == nil || svc.Spec == nil || svc.Status.GetManagedService() != nil ||
		!hasServiceHealthCheck(svc) {
		return nil
	}

	var ret []*HealthCheckTarget

	add := func(name string, cfg *corev1.Service_Spec_Config) {
		healthCheck := GetServiceHealthCheck(svc, cfg)
		if healthCheck == nil {
			return
		}

		for _, endpoint := range ucorev1.ToService(svc).GetAllUpstreamEndpointsByConfig(cfg) {
			if endpoint.User != "" || endpoint.Url == "" {
				continue
			}

			ret = append(ret, &HealthCheckTarget{
				ConfigName:  name,
				Config:      cfg,
				Endpoint:    endpoint,
				HealthCheck: healthCheck,
				Fingerprint: getHealthCheckFingerprint(svc, cfg, endpoint, healthCheck),
			})
		}
	}

	if svc.Spec.Config != nil {
		add("default", svc.Spec.Config)
	}

	for _, cfg := range svc.Spec.DynamicConfig.GetConfigs() {
		if cfg.Name == "" || cfg.Name == "default" {
			continue
		}

		add(cfg.Name, GetMergedServiceConfig(cfg, svc))
	}

	return ret
}

func hasServiceHealthCheck(svc *corev1.Service) bool {
	if getServiceHealthCheck(svc, svc.Spec.Config) != nil {
		return true
	}

	return slices.ContainsFunc(svc.Spec.DynamicConfig.GetConfigs(), func(cfg *corev1.Service_Spec_Config) bool {
		return getServiceHealthCheck(svc, cfg) != nil
	})
}

func getHealthCheckFingerprint(svc *corev1.Service, cfg *corev1.Service_Spec_Config,
	endpoint *corev1.Service_Spec_Config_Upstream_Loadbalance_Endpoint,
	healthCheck *corev1.Service_Spec_Config_HTTP_HealthCheck) string {
	h := sha256.New()
	svcCfg := ucorev1.ToServiceConfig(cfg)

	writeFingerprintField(h, []byte(svc.Spec.Mode.String()))
	writeFingerprintField(h, []byte(endpoint.Url))
	writeFingerprintMessage(h, healthCheck)
	writeFingerprintMessage(h, cfg.Tls)
	writeFingerprintMessage(h, cfg.ClientCertificate)
	writeFingerprintMessage(h, svcCfg.GetHTTPHeader().GetHost())
	if healthCheck.GetHttp().GetIncludeAuth() {
		writeFingerprintMessage(h, svcCfg.GetHTTPAuth())
	} else {
		writeFingerprintField(h, nil)
	}
	writeFingerprintField(h, fmt.Appendf(nil, "http2=%t;scheme=%s;protocol=%s",
		ucorev1.ToService(svc).IsUpstreamHTTP2ByConfig(cfg),
		ucorev1.ToService(svc).BackendSchemeByConfig(cfg),
		svcCfg.GetLLMUpstreamProtocol().String()))

	return hex.EncodeToString(h.Sum(nil))
}

func writeFingerprintMessage(h hash.Hash, msg proto.Message) {
	b, _ := proto.MarshalOptions{Deterministic: true}.Marshal(msg)
	writeFingerprintField(h, b)
}

func writeFingerprintField(h hash.Hash, b []byte) {
	h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(b))))
	h.Write(b)
}
