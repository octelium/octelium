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
	"encoding/json"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/cluster/common/components"
	"github.com/octelium/octelium/cluster/common/k8sutils"
	"github.com/octelium/octelium/cluster/common/vutils"
	"github.com/octelium/octelium/pkg/utils/ldflags"
	appsv1 "k8s.io/api/apps/v1"
	k8scorev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
)

const envoyOverloadManagerConfig = `
overload_manager:
    refresh_interval: 0.1s
    buffer_factory_config:
        minimum_account_to_track_power_of_two: 18
    resource_monitors:
        - name: envoy.resource_monitors.fixed_heap
          typed_config:
              "@type": type.googleapis.com/envoy.extensions.resource_monitors.fixed_heap.v3.FixedHeapConfig
              max_heap_size_bytes: 805306368
        - name: envoy.resource_monitors.global_downstream_max_connections
          typed_config:
              "@type": type.googleapis.com/envoy.extensions.resource_monitors.downstream_connections.v3.DownstreamConnectionsConfig
              max_active_downstream_connections: 20000
    actions:
        - name: envoy.overload_actions.shrink_heap
          triggers:
              - name: envoy.resource_monitors.fixed_heap
                threshold:
                    value: 0.75
        - name: envoy.overload_actions.reset_high_memory_stream
          triggers:
              - name: envoy.resource_monitors.fixed_heap
                threshold:
                    value: 0.75
        - name: envoy.overload_actions.stop_accepting_requests
          triggers:
              - name: envoy.resource_monitors.fixed_heap
                threshold:
                    value: 0.9
    loadshed_points:
        - name: envoy.load_shed_points.tcp_listener_accept
          triggers:
              - name: envoy.resource_monitors.fixed_heap
                threshold:
                    value: 0.95
`

const envoyGatewayConfigTemplate = `
admin:
    address:
        socket_address:
            address: 127.0.0.1
            port_value: 11011
dynamic_resources:
    lds_config:
        resource_api_version: V3
        api_config_source:
            api_type: GRPC
            transport_api_version: V3
            grpc_services:
                - envoy_grpc:
                      cluster_name: xds_cluster
    cds_config:
        resource_api_version: V3
        api_config_source:
            api_type: GRPC
            transport_api_version: V3
            grpc_services:
                - envoy_grpc:
                      cluster_name: xds_cluster
node:
    cluster: octelium
    id: octelium-ingress
static_resources:
    clusters:
        - name: xds_cluster
          cluster_type:
              name: envoy.clusters.dns
              typed_config:
                  "@type": type.googleapis.com/envoy.extensions.clusters.dns.v3.DnsCluster
          connect_timeout: 3s
          lb_policy: round_robin
          upstream_connection_options:
              tcp_keepalive:
                  keepalive_time: 30
                  keepalive_interval: 10
                  keepalive_probes: 3
          typed_extension_protocol_options:
              envoy.extensions.upstreams.http.v3.HttpProtocolOptions:
                  "@type": type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions
                  explicit_http_config:
                      http2_protocol_options: {}
          load_assignment:
              cluster_name: xds_cluster
              endpoints:
                  - lb_endpoints:
                        - endpoint:
                              address:
                                  socket_address:
                                      address: octelium-ingress.octelium.svc
                                      port_value: 8080

` + envoyOverloadManagerConfig

const envoyGatewayConfigTemplateSPIFFE = `
admin:
    address:
        socket_address:
            address: 127.0.0.1
            port_value: 11011
dynamic_resources:
    lds_config:
        resource_api_version: V3
        api_config_source:
            api_type: GRPC
            transport_api_version: V3
            grpc_services:
                - envoy_grpc:
                      cluster_name: xds_cluster
    cds_config:
        resource_api_version: V3
        api_config_source:
            api_type: GRPC
            transport_api_version: V3
            grpc_services:
                - envoy_grpc:
                      cluster_name: xds_cluster
node:
    cluster: octelium
    id: octelium-ingress
static_resources:
    clusters:
        - name: spire_agent
          type: STATIC
          connect_timeout: 3s
          typed_extension_protocol_options:
              envoy.extensions.upstreams.http.v3.HttpProtocolOptions:
                  "@type": type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions
                  explicit_http_config:
                      http2_protocol_options: {}
          load_assignment:
              cluster_name: spire_agent
              endpoints:
                  - lb_endpoints:
                        - endpoint:
                              address:
                                  pipe:
                                      path: /run/spire/sockets/spire-agent.sock
        - name: xds_cluster
          cluster_type:
              name: envoy.clusters.dns
              typed_config:
                  "@type": type.googleapis.com/envoy.extensions.clusters.dns.v3.DnsCluster
          connect_timeout: 3s
          lb_policy: round_robin
          upstream_connection_options:
              tcp_keepalive:
                  keepalive_time: 30
                  keepalive_interval: 10
                  keepalive_probes: 3
          typed_extension_protocol_options:
              envoy.extensions.upstreams.http.v3.HttpProtocolOptions:
                  "@type": type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions
                  explicit_http_config:
                      http2_protocol_options: {}
          transport_socket:
              name: envoy.transport_sockets.tls
              typed_config:
                  "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext
                  common_tls_context:
                      alpn_protocols:
                          - h2
                      tls_params:
                          tls_minimum_protocol_version: TLSv1_2
                          tls_maximum_protocol_version: TLSv1_3
                      tls_certificate_sds_secret_configs:
                          - name: default
                            sds_config:
                                resource_api_version: V3
                                api_config_source:
                                    api_type: GRPC
                                    transport_api_version: V3
                                    grpc_services:
                                        - envoy_grpc:
                                              cluster_name: spire_agent
                      validation_context_sds_secret_config:
                          name: ROOTCA
                          sds_config:
                              resource_api_version: V3
                              api_config_source:
                                  api_type: GRPC
                                  transport_api_version: V3
                                  grpc_services:
                                      - envoy_grpc:
                                            cluster_name: spire_agent
          load_assignment:
              cluster_name: xds_cluster
              endpoints:
                  - lb_endpoints:
                        - endpoint:
                              address:
                                  socket_address:
                                      address: octelium-ingress.octelium.svc
                                      port_value: 8080

` + envoyOverloadManagerConfig

const envoyPreStopScript = `printf 'POST /healthcheck/fail HTTP/1.1\r\nHost: localhost\r\n\r\n' > /dev/tcp/127.0.0.1/11011; sleep 20`

func getEnvoyIngressDataPlaneConfig(o *CommonOpts) string {
	if IsSPIFFEEnabled(o) {
		return envoyGatewayConfigTemplateSPIFFE
	}

	return envoyGatewayConfigTemplate
}

func getEnvoyIngressDataPlaneConfigMap(o *CommonOpts) *k8scorev1.ConfigMap {

	return &k8scorev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "ingress-dataplane-envoy-config",
			Namespace: ns,
		},
		Data: map[string]string{
			"config": getEnvoyIngressDataPlaneConfig(o),
		},
	}
}

func getIngressDataPlaneService(o *CommonOpts) *k8scorev1.Service {

	ret := &k8scorev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:      getComponentName(componentIngressDataPlane),
			Namespace: ns,
			Labels:    getComponentLabels(componentIngressDataPlane),
		},
		Spec: k8scorev1.ServiceSpec{
			Type:     k8scorev1.ServiceTypeLoadBalancer,
			Selector: getComponentLabels(componentIngressDataPlane),
			ExternalIPs: func() []string {
				if o.Region.Metadata.SystemLabels == nil {
					return nil
				}
				externalIPsStr, ok := o.Region.Metadata.SystemLabels["external-ips"]
				if !ok || len(externalIPsStr) == 0 {
					return nil
				}
				var externalIPs []string
				if err := json.Unmarshal([]byte(externalIPsStr), &externalIPs); err != nil {
					return nil
				}
				return externalIPs
			}(),
			Ports: []k8scorev1.ServicePort{
				{
					Protocol: k8scorev1.ProtocolTCP,
					Port: func() int32 {
						if IsIngressFrontProxyEnabled(o) {
							return 8080
						}
						return 443
					}(),
					TargetPort: intstr.IntOrString{
						Type:   intstr.Int,
						IntVal: 8080,
					},
				},
			},
		},
	}

	return ret
}

func getIngressService(c *corev1.ClusterConfig) *k8scorev1.Service {

	ret := &k8scorev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:      getComponentName(componentIngress),
			Namespace: ns,
			Labels:    getComponentLabels(componentIngress),
		},
		Spec: k8scorev1.ServiceSpec{
			Type:     k8scorev1.ServiceTypeClusterIP,
			Selector: getComponentLabels(componentIngress),
			Ports: []k8scorev1.ServicePort{
				{
					Protocol: k8scorev1.ProtocolTCP,
					Port:     8080,
					TargetPort: intstr.IntOrString{
						Type:   intstr.Int,
						IntVal: 8080,
					},
				},
			},
		},
	}

	return ret
}

func getIngressDeployment(o *CommonOpts) *appsv1.Deployment {

	deployment := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:      getComponentName(componentIngress),
			Namespace: ns,
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: nil,
			Selector: &metav1.LabelSelector{
				MatchLabels: getComponentLabels(componentIngress),
			},
			Template: k8scorev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Labels:      getComponentPodLabels(componentIngress),
					Annotations: getAnnotations(),
				},
				Spec: k8scorev1.PodSpec{
					AutomountServiceAccountToken: new(false),
					NodeSelector:                 getNodeSelectorControlPlane(o.ClusterConfig),

					Containers: []k8scorev1.Container{
						{
							Name:            componentIngress,
							Resources:       getDefaultResourceRequirements(),
							Image:           components.GetImage(components.Ingress, ""),
							ImagePullPolicy: k8sutils.GetImagePullPolicy(),
							LivenessProbe:   MainLivenessProbe(),
							SecurityContext: MainSecurityContext(),
							Env: func() []k8scorev1.EnvVar {
								ret := []k8scorev1.EnvVar{
									{
										Name:  "OCTELIUM_REGION_NAME",
										Value: o.Region.Metadata.Name,
									},
								}
								if IsIngressFrontProxyEnabled(o) {
									ret = append(ret, k8scorev1.EnvVar{
										Name:  "OCTELIUM_FRONT_PROXY_MODE",
										Value: "true",
									})
								}
								return ret
							}(),
						},
					},
				},
			},
		},
	}

	SetDeploymentSPIFFE(deployment, o)

	return deployment
}

func getIngressDataPlaneDeployment(o *CommonOpts) *appsv1.Deployment {

	c := o.ClusterConfig

	annotation := getAnnotations()
	if annotation == nil {
		annotation = make(map[string]string)
	}

	annotation["octelium.com/envoy-config-hash"] = vutils.Sha256SumHex(
		[]byte(getEnvoyIngressDataPlaneConfig(o)))

	deployment := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:        getComponentName(componentIngressDataPlane),
			Namespace:   ns,
			Labels:      getComponentLabels(componentIngressDataPlane),
			Annotations: defaultAnnotations(),
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: nil,
			Selector: &metav1.LabelSelector{
				MatchLabels: getComponentLabels(componentIngressDataPlane),
			},
			Template: k8scorev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Labels:      getComponentPodLabels(componentIngressDataPlane),
					Annotations: annotation,
				},

				Spec: k8scorev1.PodSpec{
					AutomountServiceAccountToken: new(false),
					NodeSelector:                 getNodeSelectorDataPlane(c),
					Volumes: func() []k8scorev1.Volume {
						ret := []k8scorev1.Volume{
							{
								Name: "envoy-config",
								VolumeSource: k8scorev1.VolumeSource{
									ConfigMap: &k8scorev1.ConfigMapVolumeSource{
										LocalObjectReference: k8scorev1.LocalObjectReference{
											Name: "ingress-dataplane-envoy-config",
										},
									},
								},
							},
						}

						if IsSPIFFEEnabled(o) {
							ret = append(ret, k8sutils.GetSPIFFEVolume(GetSPIFFECSIDriver(o)))
						}

						return ret
					}(),

					Containers: []k8scorev1.Container{

						{
							Name:  "envoy",
							Image: "envoyproxy/envoy:v1.40.2",
							Resources: k8scorev1.ResourceRequirements{
								Requests: getDefaultRequests(),
								Limits: func() k8scorev1.ResourceList {
									ret := getDefaultLimits()
									ret[k8scorev1.ResourceMemory] = resource.MustParse("1200Mi")
									return ret
								}(),
							},

							Command: []string{"envoy"},
							Args: func() []string {
								ret := []string{"-c", "/etc/envoy/envoy.yaml"}

								if ldflags.IsDev() {
									ret = append(ret, "-l", "debug")
								}

								return ret
							}(),
							VolumeMounts: func() []k8scorev1.VolumeMount {
								ret := []k8scorev1.VolumeMount{{
									Name:      "envoy-config",
									ReadOnly:  true,
									MountPath: "/etc/envoy/envoy.yaml",
									SubPath:   "config",
								}}

								if IsSPIFFEEnabled(o) {
									ret = append(ret, k8sutils.GetSPIFFEVolumeMount())
								}

								return ret
							}(),

							StartupProbe: &k8scorev1.Probe{
								TimeoutSeconds:   2,
								PeriodSeconds:    1,
								FailureThreshold: 150,
								ProbeHandler: k8scorev1.ProbeHandler{
									HTTPGet: &k8scorev1.HTTPGetAction{
										Path: "/ready",
										Port: intstr.FromInt32(11012),
									},
								},
							},

							ReadinessProbe: &k8scorev1.Probe{
								TimeoutSeconds:   4,
								PeriodSeconds:    3,
								FailureThreshold: 10,
								ProbeHandler: k8scorev1.ProbeHandler{
									TCPSocket: &k8scorev1.TCPSocketAction{
										Port: intstr.FromInt32(8080),
									},
								},
							},

							LivenessProbe: &k8scorev1.Probe{
								InitialDelaySeconds: 60,
								TimeoutSeconds:      4,
								PeriodSeconds:       30,
								FailureThreshold:    3,
								ProbeHandler: k8scorev1.ProbeHandler{
									HTTPGet: &k8scorev1.HTTPGetAction{
										Path: "/ready",
										Port: intstr.FromInt32(11012),
									},
								},
							},

							Lifecycle: &k8scorev1.Lifecycle{
								PreStop: &k8scorev1.LifecycleHandler{
									Exec: &k8scorev1.ExecAction{
										Command: []string{"bash", "-c", envoyPreStopScript},
									},
								},
							},

							SecurityContext: &k8scorev1.SecurityContext{
								Privileged:               new(false),
								AllowPrivilegeEscalation: new(false),
								ReadOnlyRootFilesystem:   new(true),
								RunAsNonRoot:             new(true),
								RunAsUser:                new(int64(34567)),
								RunAsGroup:               new(int64(34567)),
								Capabilities: &k8scorev1.Capabilities{
									Drop: []k8scorev1.Capability{
										"all",
									},
									Add: []k8scorev1.Capability{
										"NET_BIND_SERVICE",
									},
								},
							},
						},
					},
				},
			},
		},
	}

	return deployment
}

func getIngressNetworkPolicy(c *corev1.ClusterConfig) *networkingv1.NetworkPolicy {
	return &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:      getComponentName(componentIngress),
			Namespace: ns,
		},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{
				MatchLabels: getComponentLabels(componentIngress),
			},
			Ingress: []networkingv1.NetworkPolicyIngressRule{
				{
					Ports: []networkingv1.NetworkPolicyPort{
						{
							Protocol: &tcpProtocol,
							Port: &intstr.IntOrString{
								IntVal: 8080,
							},
						},
					},
					From: []networkingv1.NetworkPolicyPeer{
						{
							PodSelector: &metav1.LabelSelector{
								MatchLabels: map[string]string{
									"app":                         "octelium",
									"octelium.com/component-type": "cluster",
									"octelium.com/component":      componentIngressDataPlane,
								},
							},
							NamespaceSelector: &metav1.LabelSelector{
								MatchLabels: map[string]string{
									"kubernetes.io/metadata.name": ns,
								},
							},
						},
					},
				},
			},
			PolicyTypes: []networkingv1.PolicyType{
				networkingv1.PolicyTypeIngress,
			},
		},
	}
}

func CreateIngress(ctx context.Context, o *CommonOpts) error {

	if _, err := k8sutils.CreateOrUpdateConfigMap(ctx, o.K8sC, getEnvoyIngressDataPlaneConfigMap(o)); err != nil {
		return err
	}

	if _, err := k8sutils.CreateOrUpdateDeployment(ctx, o.K8sC, getIngressDataPlaneDeployment(o)); err != nil {
		return err
	}

	if _, err := k8sutils.CreateOrUpdateService(ctx, o.K8sC, getIngressDataPlaneService(o)); err != nil {
		return err
	}

	if _, err := k8sutils.CreateOrUpdateDeployment(ctx, o.K8sC, getIngressDeployment(o)); err != nil {
		return err
	}

	if _, err := k8sutils.CreateOrUpdateService(ctx, o.K8sC, getIngressService(o.ClusterConfig)); err != nil {
		return err
	}

	if _, err := k8sutils.CreateOrUpdateNetworkPolicy(ctx, o.K8sC, getIngressNetworkPolicy(o.ClusterConfig)); err != nil {
		return err
	}

	return nil
}
