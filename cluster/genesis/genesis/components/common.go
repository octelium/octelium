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

package components

import (
	"context"
	"fmt"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/cluster/common/components"
	"github.com/octelium/octelium/cluster/common/k8sutils"
	"github.com/octelium/octelium/cluster/common/octeliumc"
	"github.com/octelium/octelium/cluster/common/vutils"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	appsv1 "k8s.io/api/apps/v1"
	k8scorev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

func defaultAnnotations() map[string]string {

	ret := make(map[string]string)
	ret["octelium.com/last-touched"] = vutils.NowRFC3339Nano()

	return ret
}

func getNodeSelectorDataPlane(c *corev1.ClusterConfig) map[string]string {
	return map[string]string{
		"octelium.com/node-mode-dataplane": "",
	}
}

func getNodeSelectorControlPlane(c *corev1.ClusterConfig) map[string]string {
	return map[string]string{
		"octelium.com/node-mode-controlplane": "",
	}
}

func getPostgresEnv() []k8scorev1.EnvVar {
	return []k8scorev1.EnvVar{
		{
			Name: "OCTELIUM_POSTGRES_USERNAME",
			ValueFrom: &k8scorev1.EnvVarSource{
				SecretKeyRef: &k8scorev1.SecretKeySelector{
					LocalObjectReference: k8scorev1.LocalObjectReference{
						Name: "octelium-postgres",
					},
					Key: "username",
				},
			},
		},
		{
			Name: "OCTELIUM_POSTGRES_PASSWORD",
			ValueFrom: &k8scorev1.EnvVarSource{
				SecretKeyRef: &k8scorev1.SecretKeySelector{
					LocalObjectReference: k8scorev1.LocalObjectReference{
						Name: "octelium-postgres",
					},
					Key: "postgres-password",
				},
			},
		},
		{
			Name: "OCTELIUM_POSTGRES_HOST",
			ValueFrom: &k8scorev1.EnvVarSource{
				SecretKeyRef: &k8scorev1.SecretKeySelector{
					LocalObjectReference: k8scorev1.LocalObjectReference{
						Name: "octelium-postgres",
					},
					Key: "host",
				},
			},
		},
		{
			Name: "OCTELIUM_POSTGRES_PORT",
			ValueFrom: &k8scorev1.EnvVarSource{
				SecretKeyRef: &k8scorev1.SecretKeySelector{
					LocalObjectReference: k8scorev1.LocalObjectReference{
						Name: "octelium-postgres",
					},
					Key: "port",
				},
			},
		},
		{
			Name: "OCTELIUM_POSTGRES_DATABASE",
			ValueFrom: &k8scorev1.EnvVarSource{
				SecretKeyRef: &k8scorev1.SecretKeySelector{
					LocalObjectReference: k8scorev1.LocalObjectReference{
						Name: "octelium-postgres",
					},
					Key: "database",
				},
			},
		},
		{
			Name: "OCTELIUM_POSTGRES_NOSSL",
			ValueFrom: &k8scorev1.EnvVarSource{
				SecretKeyRef: &k8scorev1.SecretKeySelector{
					LocalObjectReference: k8scorev1.LocalObjectReference{
						Name: "octelium-postgres",
					},
					Key: "no_ssl",
				},
			},
		},
	}
}

func GetPostgresEnv() []k8scorev1.EnvVar {
	return getPostgresEnv()
}

func getRedisEnv() []k8scorev1.EnvVar {
	return []k8scorev1.EnvVar{
		{
			Name: "OCTELIUM_REDIS_PASSWORD",
			ValueFrom: &k8scorev1.EnvVarSource{
				SecretKeyRef: &k8scorev1.SecretKeySelector{
					LocalObjectReference: k8scorev1.LocalObjectReference{
						Name: "octelium-redis",
					},
					Key: "password",
				},
			},
		},
		{
			Name: "OCTELIUM_REDIS_HOST",
			ValueFrom: &k8scorev1.EnvVarSource{
				SecretKeyRef: &k8scorev1.SecretKeySelector{
					LocalObjectReference: k8scorev1.LocalObjectReference{
						Name: "octelium-redis",
					},
					Key: "host",
				},
			},
		},
		{
			Name: "OCTELIUM_REDIS_PORT",
			ValueFrom: &k8scorev1.EnvVarSource{
				SecretKeyRef: &k8scorev1.SecretKeySelector{
					LocalObjectReference: k8scorev1.LocalObjectReference{
						Name: "octelium-redis",
					},
					Key: "port",
				},
			},
		},
		{
			Name: "OCTELIUM_REDIS_USERNAME",
			ValueFrom: &k8scorev1.EnvVarSource{
				SecretKeyRef: &k8scorev1.SecretKeySelector{
					LocalObjectReference: k8scorev1.LocalObjectReference{
						Name: "octelium-redis",
					},
					Key: "username",
				},
			},
		},
		{
			Name: "OCTELIUM_REDIS_DATABASE",
			ValueFrom: &k8scorev1.EnvVarSource{
				SecretKeyRef: &k8scorev1.SecretKeySelector{
					LocalObjectReference: k8scorev1.LocalObjectReference{
						Name: "octelium-redis",
					},
					Key: "database",
				},
			},
		},
		{
			Name: "OCTELIUM_REDIS_USE_TLS",
			ValueFrom: &k8scorev1.EnvVarSource{
				SecretKeyRef: &k8scorev1.SecretKeySelector{
					LocalObjectReference: k8scorev1.LocalObjectReference{
						Name: "octelium-redis",
					},
					Key: "use_tls",
				},
			},
		},
	}
}

func GetRedisEnv() []k8scorev1.EnvVar {
	return getRedisEnv()
}

var tcpProtocol = k8scorev1.ProtocolTCP
var udpProtocol = k8scorev1.ProtocolUDP

func getComponentName(arg string) string {
	return fmt.Sprintf("octelium-%s", arg)
}

const ns = "octelium"

func getComponentLabels(arg string) map[string]string {
	return map[string]string{
		"app":                         "octelium",
		"octelium.com/component":      arg,
		"octelium.com/component-type": "cluster",
	}
}

func getComponentPodLabels(arg string) map[string]string {
	ret := getComponentLabels(arg)
	ret["octelium.com/component-namespace"] = components.ComponentNamespaceOctelium
	return ret
}

func getAnnotations() map[string]string {
	return map[string]string{
		"octelium.com/install-uid": utilrand.GetRandomStringLowercase(8),
	}
}

func getLegacyAnnotations() map[string]string {
	return map[string]string{
		"octelium.com/deprecated": "Only used by the Genesis Jobs of older octops and Cluster Manager versions. To be removed in v1.0.0",
	}
}

const componentGWAgent = "gwagent"
const componentIngress = "ingress"
const componentIngressDataPlane = "ingress-dataplane"
const componentNocturne = "nocturne"
const componentNocturneRuntime = "nocturne-runtime"
const componentRscServer = "rscserver"
const componentOctovigil = "octovigil"

func getServiceUpstreamNetworkPolicy() *networkingv1.NetworkPolicy {

	return &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "svc-upstream",
			Namespace: vutils.K8sNS,
		},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{
				MatchLabels: map[string]string{
					"app":                         "octelium",
					"octelium.com/component-type": "cluster",
					"octelium.com/component":      "svc-k8s-upstream",
				},
			},

			Ingress: []networkingv1.NetworkPolicyIngressRule{
				{

					From: []networkingv1.NetworkPolicyPeer{
						{
							PodSelector: &metav1.LabelSelector{
								MatchLabels: map[string]string{
									"app":                         "octelium",
									"octelium.com/component-type": "cluster",
									"octelium.com/component":      "svc",
								},
							},
							NamespaceSelector: &metav1.LabelSelector{
								MatchLabels: map[string]string{
									"kubernetes.io/metadata.name": "octelium",
								},
							},
						},

						{
							// Genesis could run in default or octelium namespaces
							PodSelector: &metav1.LabelSelector{
								MatchLabels: map[string]string{
									"app":                    "octelium",
									"octelium.com/component": "genesis",
								},
							},
							NamespaceSelector: &metav1.LabelSelector{},
						},
					},
				},
			},
			Egress: []networkingv1.NetworkPolicyEgressRule{
				{
					To: []networkingv1.NetworkPolicyPeer{
						{
							IPBlock: &networkingv1.IPBlock{
								CIDR: "0.0.0.0/0",
								Except: []string{
									"10.0.0.0/8",
									"172.16.0.0/12",
									"192.168.0.0/16",
									"100.64.0.0/10",
									"169.254.0.0/16",
								},
							},
						},

						{
							IPBlock: &networkingv1.IPBlock{
								CIDR: "::/0",
								Except: []string{
									"fc00::/7",
								},
							},
						},
					},
				},
			},

			PolicyTypes: []networkingv1.PolicyType{
				networkingv1.PolicyTypeIngress,
				networkingv1.PolicyTypeEgress,
			},
		},
	}
}

func InstallCommon(ctx context.Context, o *CommonOpts) error {

	if _, err := k8sutils.CreateOrUpdateNetworkPolicy(ctx, o.K8sC, getServiceUpstreamNetworkPolicy()); err != nil {
		return err
	}

	return nil
}

func getDefaultRequests() k8scorev1.ResourceList {
	return k8scorev1.ResourceList{
		k8scorev1.ResourceMemory: resource.MustParse("5Mi"),
		k8scorev1.ResourceCPU:    resource.MustParse("10m"),
	}
}

func GetDefaultRequests() k8scorev1.ResourceList {
	return getDefaultRequests()
}

func getDefaultLimits() k8scorev1.ResourceList {
	return k8sutils.GetDefaultLimits()
}

func GetDefaultLimits() k8scorev1.ResourceList {
	return getDefaultLimits()
}

func getGoMemoryLimit(limits k8scorev1.ResourceList) string {
	return fmt.Sprintf("%d", limits.Memory().Value()/10*9)
}

func getDefaultResourceRequirements() k8scorev1.ResourceRequirements {
	return k8scorev1.ResourceRequirements{
		Requests: getDefaultRequests(),
		Limits:   getDefaultLimits(),
	}
}

func GetDefaultResourceRequirements() k8scorev1.ResourceRequirements {
	return getDefaultResourceRequirements()
}

type CommonOpts struct {
	OcteliumC     octeliumc.ClientInterface
	K8sC          kubernetes.Interface
	ClusterConfig *corev1.ClusterConfig
	Region        *corev1.Region
}

func GetInstallation(o *CommonOpts) *corev1.ClusterConfig_Status_Installation {
	if o == nil {
		return nil
	}
	return o.ClusterConfig.GetStatus().GetInstallation()
}

func IsSPIFFEEnabled(o *CommonOpts) bool {
	return GetInstallation(o).GetSpiffe().GetEnable()
}

func GetSPIFFECSIDriver(o *CommonOpts) string {
	return GetInstallation(o).GetSpiffe().GetCsiDriver().GetName()
}

func GetSPIFFETrustDomain(o *CommonOpts) string {
	return GetInstallation(o).GetSpiffe().GetTrustDomain()
}

func IsIngressFrontProxyEnabled(o *CommonOpts) bool {
	return GetInstallation(o).GetIngress().GetFrontProxy().GetEnable()
}

func SetDeploymentSPIFFE(dep *appsv1.Deployment, o *CommonOpts) {
	if !IsSPIFFEEnabled(o) {
		return
	}

	dep.Spec.Template.Spec.Volumes = append(dep.Spec.Template.Spec.Volumes,
		k8sutils.GetSPIFFEVolume(GetSPIFFECSIDriver(o)))

	c := &dep.Spec.Template.Spec.Containers[0]
	c.VolumeMounts = append(c.VolumeMounts, k8sutils.GetSPIFFEVolumeMount())
	c.Env = SetSPIFFEEnv(c.Env, o)
}

func SetSPIFFEEnv(env []k8scorev1.EnvVar, o *CommonOpts) []k8scorev1.EnvVar {
	if !IsSPIFFEEnabled(o) {
		return env
	}

	env = setEnvIfAbsent(env, "OCTELIUM_ENABLE_SPIFFE_CSI", "true")

	if val := GetSPIFFECSIDriver(o); val != "" {
		env = setEnvIfAbsent(env, "OCTELIUM_SPIFFE_CSI_DRIVER", val)
	}
	if val := GetSPIFFETrustDomain(o); val != "" {
		env = setEnvIfAbsent(env, "OCTELIUM_SPIFFE_TRUST_DOMAIN", val)
	}

	return env
}

func setEnvIfAbsent(env []k8scorev1.EnvVar, name, value string) []k8scorev1.EnvVar {
	for _, itm := range env {
		if itm.Name == name {
			return env
		}
	}

	return append(env, k8scorev1.EnvVar{Name: name, Value: value})
}

func MainLivenessProbe() *k8scorev1.Probe {
	return &k8scorev1.Probe{
		InitialDelaySeconds: 60,
		TimeoutSeconds:      4,
		PeriodSeconds:       30,
		FailureThreshold:    3,
		ProbeHandler: k8scorev1.ProbeHandler{
			GRPC: &k8scorev1.GRPCAction{
				Port: int32(vutils.HealthCheckPortMain),
			},
		},
	}
}

func MainSecurityContext() *k8scorev1.SecurityContext {
	return &k8scorev1.SecurityContext{
		ReadOnlyRootFilesystem:   new(true),
		AllowPrivilegeEscalation: new(false),
		// RunAsNonRoot:             new(true),
		Capabilities: &k8scorev1.Capabilities{
			Drop: []k8scorev1.Capability{"ALL"},
		},
	}
}
