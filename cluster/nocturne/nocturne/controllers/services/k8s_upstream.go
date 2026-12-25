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

package svccontroller

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/asaskevich/govalidator"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/common/k8sutils"
	"github.com/octelium/octelium/pkg/apiutils/ucorev1"
	"github.com/pkg/errors"
	"go.uber.org/zap"
	appsv1 "k8s.io/api/apps/v1"
	k8scorev1 "k8s.io/api/core/v1"
	k8serr "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	k8smetav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/intstr"
)

func (c *Controller) setK8sUpstream(ctx context.Context, svc *corev1.Service, ownerCM *k8scorev1.ConfigMap) error {
	desired := make(map[string]*appsv1.Deployment)

	if svc.Spec.Config != nil && svc.Spec.Config.Upstream != nil && svc.Spec.Config.Upstream.GetContainer() != nil {
		cfg := svc.Spec.Config

		zap.L().Debug("Setting default config k8s upstream for Service", zap.String("name", svc.Metadata.Name))

		passwordSec, err := c.setK8sUpstreamCredSecret(ctx, svc, cfg, ownerCM)
		if err != nil {
			return errors.Errorf("Could not set upstream cred secret: %+v", err)
		}

		dep, err := c.getK8sUpstreamDeployment(ctx, svc, cfg, passwordSec, ownerCM)
		if err != nil {
			return err
		}

		c.addK8sUpstream(ownerCM, k8sUpstreamKindDeployment, dep.Name)
		if _, err := k8sutils.CreateOrUpdateDeployment(ctx, c.k8sC,
			dep); err != nil {
			return err
		}

		c.addK8sUpstream(ownerCM, k8sUpstreamKindService, dep.Name)
		if _, err := k8sutils.CreateOrUpdateService(ctx, c.k8sC,
			c.getK8sUpstreamService(svc, cfg, ownerCM)); err != nil {
			return err
		}
		desired[dep.Name] = dep
	}

	if svc.Spec.DynamicConfig != nil {
		for _, dCfg := range svc.Spec.DynamicConfig.Configs {
			if dCfg.Upstream != nil && dCfg.Upstream.GetContainer() != nil {

				cfg := dCfg
				zap.L().Debug("Setting config k8s upstream for Service",
					zap.String("name", svc.Metadata.Name), zap.String("config", cfg.Name))

				passwordSec, err := c.setK8sUpstreamCredSecret(ctx, svc, cfg, ownerCM)
				if err != nil {
					return errors.Errorf("Could not set upstream cred secret: %+v", err)
				}

				dep, err := c.getK8sUpstreamDeployment(ctx, svc, cfg, passwordSec, ownerCM)
				if err != nil {
					return err
				}
				c.addK8sUpstream(ownerCM, k8sUpstreamKindDeployment, dep.Name)
				if _, err := k8sutils.CreateOrUpdateDeployment(ctx,
					c.k8sC, dep); err != nil {
					return err
				}

				c.addK8sUpstream(ownerCM, k8sUpstreamKindService, dep.Name)
				if _, err := k8sutils.CreateOrUpdateService(ctx, c.k8sC,
					c.getK8sUpstreamService(svc, cfg, ownerCM)); err != nil {
					return err
				}
				desired[dep.Name] = dep
			}
		}
	}

	return c.deleteUnusedK8sUpstreams(ctx, svc, ownerCM, desired)
}

func (c *Controller) addK8sUpstream(ownerCM *k8scorev1.ConfigMap, kind k8sUpstreamKind, name string) {
	c.k8sUpstreamStore.add(ownerCM.Name, k8sUpstreamResource{kind: kind, name: name})
}

func (c *Controller) deleteUnusedK8sUpstreams(ctx context.Context, svc *corev1.Service,
	ownerCM *k8scorev1.ConfigMap, desired map[string]*appsv1.Deployment) error {
	if ownerCM.UID == "" {
		return nil
	}

	resources, err := c.k8sUpstreamStore.list(ctx, ownerCM.Name)
	if err != nil {
		return err
	}

	unused, err := c.getUnusedK8sUpstreams(ctx, svc, resources, desired)
	if err != nil {
		return err
	}

	for _, rsc := range unused {
		if err := c.deleteUnusedK8sUpstream(ctx, svc, ownerCM, rsc); err != nil {
			return err
		}
		c.k8sUpstreamStore.remove(ownerCM.Name, rsc)
	}

	return nil
}

func (c *Controller) getUnusedK8sUpstreams(ctx context.Context, svc *corev1.Service,
	resources []k8sUpstreamResource, desired map[string]*appsv1.Deployment) ([]k8sUpstreamResource, error) {
	wantedSecrets := make(map[string]bool)
	for _, dep := range desired {
		setK8sUpstreamSecretNames(&dep.Spec.Template.Spec, wantedSecrets)
	}
	if svc.Status.ManagedService != nil {
		wantedSecrets[svc.Status.ManagedService.ImagePullSecret] = true
	}

	isUnused := func(rsc k8sUpstreamResource) bool {
		if rsc.kind == k8sUpstreamKindSecret {
			return !wantedSecrets[rsc.name]
		}
		return desired[rsc.name] == nil
	}

	hasUnusedSecret := slices.ContainsFunc(resources, func(rsc k8sUpstreamResource) bool {
		return rsc.kind == k8sUpstreamKindSecret && isUnused(rsc)
	})
	if hasUnusedSecret && len(desired) > 0 {
		pods, err := c.k8sC.CoreV1().Pods(ns).List(ctx, k8smetav1.ListOptions{
			LabelSelector: labels.Set{
				"octelium.com/svc-uid":   svc.Metadata.Uid,
				"octelium.com/component": "svc-k8s-upstream",
			}.AsSelector().String(),
		})
		if err != nil {
			return nil, err
		}
		for _, pod := range pods.Items {
			name := k8sutils.GetSvcK8sUpstreamHostname(svc, pod.Labels["octelium.com/svc-upstream-cfg"])
			if desired[name] != nil {
				setK8sUpstreamSecretNames(&pod.Spec, wantedSecrets)
			}
		}
	}

	return slices.DeleteFunc(resources, func(rsc k8sUpstreamResource) bool {
		return !isUnused(rsc)
	}), nil
}

func (c *Controller) deleteUnusedK8sUpstream(ctx context.Context, svc *corev1.Service,
	ownerCM *k8scorev1.ConfigMap, rsc k8sUpstreamResource) error {
	isOwned := func(obj k8smetav1.Object, svcUID string) bool {
		owner := k8smetav1.GetControllerOf(obj)
		return owner != nil && isK8sUpstreamOwner(owner) &&
			owner.Name == ownerCM.Name && owner.UID == ownerCM.UID && svcUID == svc.Metadata.Uid
	}

	switch rsc.kind {
	case k8sUpstreamKindDeployment:
		return deleteOwnedK8sResource(ctx, rsc.name,
			c.k8sC.AppsV1().Deployments(ns).Get, c.k8sC.AppsV1().Deployments(ns).Delete,
			func(itm *appsv1.Deployment) bool {
				return isOwned(itm, itm.Spec.Template.Labels["octelium.com/svc-uid"])
			})
	case k8sUpstreamKindService:
		return deleteOwnedK8sResource(ctx, rsc.name,
			c.k8sC.CoreV1().Services(ns).Get, c.k8sC.CoreV1().Services(ns).Delete,
			func(itm *k8scorev1.Service) bool {
				return isOwned(itm, itm.Spec.Selector["octelium.com/svc-uid"])
			})
	case k8sUpstreamKindSecret:
		return deleteOwnedK8sResource(ctx, rsc.name,
			c.k8sC.CoreV1().Secrets(ns).Get, c.k8sC.CoreV1().Secrets(ns).Delete,
			func(itm *k8scorev1.Secret) bool {
				if !strings.HasPrefix(itm.Name, fmt.Sprintf("svc-env-%s-", svc.Metadata.Uid)) &&
					!strings.HasPrefix(itm.Name, fmt.Sprintf("regcred-%s-", svc.Metadata.Uid)) {
					return false
				}
				return isOwned(itm, svc.Metadata.Uid)
			})
	default:
		return errors.Errorf("Unknown k8s upstream resource kind: %d", rsc.kind)
	}
}

func deleteOwnedK8sResource[T k8smetav1.Object](ctx context.Context, name string,
	getFn func(ctx context.Context, name string, opts k8smetav1.GetOptions) (T, error),
	deleteFn func(ctx context.Context, name string, opts k8smetav1.DeleteOptions) error,
	isOwned func(itm T) bool) error {
	itm, err := getFn(ctx, name, k8smetav1.GetOptions{})
	if k8serr.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !isOwned(itm) {
		return nil
	}

	err = deleteFn(ctx, name, k8smetav1.DeleteOptions{
		Preconditions: &k8smetav1.Preconditions{
			UID:             new(itm.GetUID()),
			ResourceVersion: new(itm.GetResourceVersion()),
		},
		PropagationPolicy: new(k8smetav1.DeletePropagationBackground),
	})
	if err != nil && !k8serr.IsNotFound(err) {
		return err
	}

	return nil
}

func setK8sUpstreamSecretNames(spec *k8scorev1.PodSpec, secrets map[string]bool) {
	for _, ref := range spec.ImagePullSecrets {
		secrets[ref.Name] = true
	}
	for _, containers := range [][]k8scorev1.Container{spec.Containers, spec.InitContainers} {
		for _, container := range containers {
			for _, env := range container.Env {
				if env.ValueFrom != nil && env.ValueFrom.SecretKeyRef != nil {
					secrets[env.ValueFrom.SecretKeyRef.Name] = true
				}
			}
			for _, env := range container.EnvFrom {
				if env.SecretRef != nil {
					secrets[env.SecretRef.Name] = true
				}
			}
		}
	}
	for _, volume := range spec.Volumes {
		if volume.Secret != nil {
			secrets[volume.Secret.SecretName] = true
		}
		if volume.Projected != nil {
			for _, source := range volume.Projected.Sources {
				if source.Secret != nil {
					secrets[source.Secret.Name] = true
				}
			}
		}
	}
}

func (c *Controller) getK8sUpstreamLabels(svc *corev1.Service, name string) map[string]string {
	return map[string]string{
		"app":                           "octelium",
		"octelium.com/component-type":   "cluster",
		"octelium.com/component":        "svc-k8s-upstream",
		"octelium.com/svc":              svc.Metadata.Name,
		"octelium.com/namespace":        svc.Status.NamespaceRef.Name,
		"octelium.com/svc-uid":          svc.Metadata.Uid,
		"octelium.com/svc-upstream-cfg": name,
	}
}

func (c *Controller) getK8sUpstreamCredDomain(cfg *corev1.Service_Spec_Config) string {
	spec := cfg.GetUpstream().GetContainer()
	if server := spec.GetCredentials().GetUsernamePassword().GetServer(); server != "" {
		return server
	}

	firstPart, _, ok := strings.Cut(spec.GetImage(), "/")
	if !ok {
		return "docker.io"
	}

	if firstPart == "localhost" || strings.ContainsAny(firstPart, ".:") || strings.ToLower(firstPart) != firstPart {
		return firstPart
	}

	return "docker.io"
}

func (c *Controller) getK8sUpstreamCredSecretName(svc *corev1.Service,
	cfg *corev1.Service_Spec_Config, passwordSec *corev1.Secret) string {
	name := fmt.Sprintf("regcred-%s-%s", svc.Metadata.Uid, passwordSec.Metadata.Uid)
	creds := cfg.GetUpstream().GetContainer().GetCredentials().GetUsernamePassword()
	domain := c.getK8sUpstreamCredDomain(cfg)
	configs := append([]*corev1.Service_Spec_Config{svc.GetSpec().GetConfig()},
		svc.GetSpec().GetDynamicConfig().GetConfigs()...)
	for _, other := range configs {
		otherCreds := other.GetUpstream().GetContainer().GetCredentials().GetUsernamePassword()
		if otherCreds.GetPassword().GetFromSecret() != creds.GetPassword().GetFromSecret() {
			continue
		}
		if otherCreds.GetUsername() != creds.GetUsername() || c.getK8sUpstreamCredDomain(other) != domain {
			sh := sha256.Sum256([]byte(fmt.Sprintf("%q:%q", domain, creds.GetUsername())))
			return fmt.Sprintf("%s-%x", name, sh)
		}
	}
	return name
}

func (c *Controller) setK8sUpstreamCredSecret(ctx context.Context,
	svc *corev1.Service, cfg *corev1.Service_Spec_Config, ownerCM *k8scorev1.ConfigMap) (*corev1.Secret, error) {

	if cfg == nil || cfg.GetUpstream() == nil ||
		cfg.GetUpstream().GetContainer() == nil ||
		cfg.GetUpstream().GetContainer().Credentials == nil ||
		cfg.GetUpstream().GetContainer().Credentials.GetUsernamePassword() == nil {
		zap.L().Debug("No credentials for this managedContainer svc. Nothing to be done",
			zap.String("uid", svc.Metadata.Uid))
		return nil, nil
	}

	creds := cfg.GetUpstream().GetContainer().Credentials
	if creds == nil || creds.GetUsernamePassword() == nil || creds.GetUsernamePassword().GetPassword() == nil ||
		creds.GetUsernamePassword().GetPassword().GetFromSecret() == "" {
		return nil, errors.Errorf("No creds found for managed container: %s", svc.Metadata.Uid)
	}

	zap.L().Debug("Setting password credential Secret for managedContainer svc",
		zap.String("svc", svc.Metadata.Name),
		zap.String("secret", creds.GetUsernamePassword().GetPassword().GetFromSecret()))

	passwordSec, err := c.octeliumC.CoreC().GetSecret(ctx, &rmetav1.GetOptions{
		Name: creds.GetUsernamePassword().GetPassword().GetFromSecret(),
	})
	if err != nil {
		return nil, err
	}

	dockerConfig := map[string]any{
		"auths": map[string]any{
			c.getK8sUpstreamCredDomain(cfg): map[string]any{
				"auth": base64.StdEncoding.EncodeToString(
					[]byte(fmt.Sprintf("%s:%s",
						creds.GetUsernamePassword().Username, ucorev1.ToSecret(passwordSec).GetValueStr()))),
			},
		},
	}

	dockerJsonBytes, err := json.Marshal(dockerConfig)
	if err != nil {
		return nil, err
	}

	req := &k8scorev1.Secret{
		ObjectMeta: k8smetav1.ObjectMeta{
			Name:      c.getK8sUpstreamCredSecretName(svc, cfg, passwordSec),
			Namespace: ns,
			OwnerReferences: []k8smetav1.OwnerReference{
				*k8smetav1.NewControllerRef(ownerCM, k8scorev1.SchemeGroupVersion.WithKind("ConfigMap")),
			},
		},
		StringData: map[string]string{
			".dockerconfigjson": string(dockerJsonBytes),
		},

		Type: k8scorev1.SecretTypeDockerConfigJson,
	}

	c.addK8sUpstream(ownerCM, k8sUpstreamKindSecret, req.Name)
	_, err = k8sutils.CreateOrUpdateSecret(ctx, c.k8sC, req)
	if err != nil {
		return nil, err
	}

	return passwordSec, nil
}

func (c *Controller) getK8sUpstreamDeployment(ctx context.Context, svc *corev1.Service,
	cfg *corev1.Service_Spec_Config, passwordSec *corev1.Secret, ownerCM *k8scorev1.ConfigMap) (*appsv1.Deployment, error) {

	spec := cfg.GetUpstream().GetContainer()
	labels := c.getK8sUpstreamLabels(svc, cfg.Name)

	podSpec, err := c.getK8sUpstreamPod(ctx, cfg, svc, passwordSec, ownerCM)
	if err != nil {
		return nil, err
	}

	return &appsv1.Deployment{
		ObjectMeta: k8smetav1.ObjectMeta{
			Name:      k8sutils.GetSvcK8sUpstreamHostname(svc, cfg.Name),
			Namespace: ns,
			OwnerReferences: []k8smetav1.OwnerReference{
				*k8smetav1.NewControllerRef(ownerCM, k8scorev1.SchemeGroupVersion.WithKind("ConfigMap")),
			},
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: func() *int32 {
				if spec.Replicas < 1 {
					return nil
				}

				return new(int32(spec.Replicas))
			}(),
			Selector: &k8smetav1.LabelSelector{
				MatchLabels: labels,
			},
			Template: k8scorev1.PodTemplateSpec{
				ObjectMeta: k8smetav1.ObjectMeta{
					Labels: labels,

					/*
						Annotations: map[string]string{
							"octelium.com/install-uid": utilrand.GetRandomStringLowercase(8),
						},
					*/
				},
				Spec: *podSpec,
			},
		},
	}, nil
}

func (c *Controller) getK8sUpstreamPod(ctx context.Context,
	cfg *corev1.Service_Spec_Config, svc *corev1.Service, passwordSec *corev1.Secret,
	ownerCM *k8scorev1.ConfigMap) (*k8scorev1.PodSpec, error) {

	spec := cfg.GetUpstream().GetContainer()

	ret := &k8scorev1.PodSpec{
		AutomountServiceAccountToken: new(false),
		EnableServiceLinks:           new(false),
		DNSPolicy:                    k8scorev1.DNSNone,
		DNSConfig: &k8scorev1.PodDNSConfig{
			Nameservers: []string{"8.8.8.8", "1.1.1.1"},
		},
		Hostname: "octelium",
		SecurityContext: &k8scorev1.PodSecurityContext{
			Sysctls: []k8scorev1.Sysctl{
				{
					Name:  "net.ipv4.ip_unprivileged_port_start",
					Value: "1",
				},
			},
		},

		ImagePullSecrets: func() []k8scorev1.LocalObjectReference {
			if spec.Credentials != nil {
				return []k8scorev1.LocalObjectReference{
					{
						Name: c.getK8sUpstreamCredSecretName(svc, cfg, passwordSec),
					},
				}
			} else {
				return nil
			}
		}(),
		NodeSelector: func() map[string]string {
			return map[string]string{
				"octelium.com/node-mode-dataplane": "",
			}
		}(),
		Volumes: func() []k8scorev1.Volume {
			if len(spec.Volumes) < 1 {
				return nil
			}

			var ret []k8scorev1.Volume

			for _, vol := range spec.Volumes {
				volume := k8scorev1.Volume{
					Name: vol.Name,
				}

				switch vol.Type.(type) {
				case *corev1.Service_Spec_Config_Upstream_Container_Volume_PersistentVolumeClaim_:
					volume.VolumeSource = k8scorev1.VolumeSource{
						PersistentVolumeClaim: &k8scorev1.PersistentVolumeClaimVolumeSource{
							ClaimName: vol.GetPersistentVolumeClaim().Name,
						},
					}
				case *corev1.Service_Spec_Config_Upstream_Container_Volume_EmptyDir_:
					volume.VolumeSource = k8scorev1.VolumeSource{
						EmptyDir: &k8scorev1.EmptyDirVolumeSource{
							SizeLimit: func() *resource.Quantity {
								if vol.GetEmptyDir().SizeLimitMegabytes > 0 {
									return k8sutils.GetResourceQuantityMust(
										fmt.Sprintf("%dMi", vol.GetEmptyDir().SizeLimitMegabytes))
								}
								return nil
							}(),
						},
					}
				default:
					continue
				}

				ret = append(ret, volume)
			}

			return ret
		}(),
	}

	{

		limits := k8scorev1.ResourceList{
			k8scorev1.ResourceMemory: resource.MustParse(
				fmt.Sprintf("%dMi", func() uint32 {
					if spec.ResourceLimit == nil || spec.ResourceLimit.Memory == nil ||
						spec.ResourceLimit.Memory.Megabytes == 0 {
						return 512
					}
					return spec.ResourceLimit.Memory.Megabytes
				}())),
			k8scorev1.ResourceCPU: resource.MustParse(
				fmt.Sprintf("%dm", func() uint32 {
					if spec.ResourceLimit == nil || spec.ResourceLimit.Cpu == nil ||
						spec.ResourceLimit.Cpu.Millicores == 0 {
						return 1000
					}

					return spec.ResourceLimit.Cpu.Millicores
				}())),
			k8scorev1.ResourceEphemeralStorage: resource.MustParse("5000Mi"),
		}

		if spec.ResourceLimit != nil && len(spec.ResourceLimit.Ext) > 0 {
			for key, v := range spec.ResourceLimit.Ext {
				if val, err := resource.ParseQuantity(v); err == nil && key != "" {
					limits[k8scorev1.ResourceName(key)] = val
				}
			}
		}

		container := k8scorev1.Container{
			Name:    "backend",
			Image:   spec.Image,
			Command: spec.Command,
			Args:    spec.Args,
			// ImagePullPolicy: k8sutils.GetImagePullPolicy(),
			Resources: k8scorev1.ResourceRequirements{
				Requests: k8scorev1.ResourceList{
					k8scorev1.ResourceMemory:           resource.MustParse("5Mi"),
					k8scorev1.ResourceCPU:              resource.MustParse("10m"),
					k8scorev1.ResourceEphemeralStorage: resource.MustParse("50Mi"),
				},
				Limits: limits,
			},
			SecurityContext: &k8scorev1.SecurityContext{
				Privileged:               new(false),
				AllowPrivilegeEscalation: new(false),
				RunAsUser: func() *int64 {
					if spec.SecurityContext == nil ||
						spec.SecurityContext.RunAsUser == 0 ||
						spec.SecurityContext.RunAsUser > 1000000 {
						return nil
					}
					return new(int64(spec.SecurityContext.RunAsUser))
				}(),
				ReadOnlyRootFilesystem: func() *bool {
					if spec.SecurityContext == nil {
						return nil
					}
					return new(spec.SecurityContext.ReadOnlyRootFilesystem)
				}(),

				Capabilities: func() *k8scorev1.Capabilities {
					if spec.SecurityContext == nil || spec.SecurityContext.Capabilities == nil {
						return nil
					}
					caps := spec.SecurityContext.Capabilities

					return &k8scorev1.Capabilities{
						Add: func() []k8scorev1.Capability {
							var ret []k8scorev1.Capability
							for _, cap := range caps.Add {
								ret = append(ret, k8scorev1.Capability(cap))
							}
							return ret
						}(),
						Drop: func() []k8scorev1.Capability {
							var ret []k8scorev1.Capability
							for _, cap := range caps.Drop {
								ret = append(ret, k8scorev1.Capability(cap))
							}
							return ret
						}(),
					}
				}(),
			},
			VolumeMounts: func() []k8scorev1.VolumeMount {
				if len(spec.VolumeMounts) < 1 {
					return nil
				}

				var ret []k8scorev1.VolumeMount

				for _, mount := range spec.VolumeMounts {
					ret = append(ret, k8scorev1.VolumeMount{
						Name:      mount.Name,
						MountPath: mount.MountPath,
						SubPath:   mount.SubPath,
						ReadOnly:  mount.ReadOnly,
					})
				}

				return ret
			}(),
		}

		getProbe := func(probe *corev1.Service_Spec_Config_Upstream_Container_Probe) *k8scorev1.Probe {
			ret := &k8scorev1.Probe{
				InitialDelaySeconds: probe.InitialDelaySeconds,
				TimeoutSeconds:      probe.TimeoutSeconds,
				PeriodSeconds:       probe.PeriodSeconds,
				SuccessThreshold:    probe.SuccessThreshold,
				FailureThreshold:    probe.FailureThreshold,
			}
			switch probe.Type.(type) {
			case *corev1.Service_Spec_Config_Upstream_Container_Probe_Grpc:
				ret.ProbeHandler = k8scorev1.ProbeHandler{
					GRPC: &k8scorev1.GRPCAction{
						Port: int32(probe.GetGrpc().Port),
					},
				}
			case *corev1.Service_Spec_Config_Upstream_Container_Probe_HttpGet:
				ret.ProbeHandler = k8scorev1.ProbeHandler{
					HTTPGet: &k8scorev1.HTTPGetAction{
						Path: probe.GetHttpGet().Path,
						Port: intstr.FromInt32(int32(probe.GetHttpGet().Port)),
					},
				}
			case *corev1.Service_Spec_Config_Upstream_Container_Probe_TcpSocket:
				ret.ProbeHandler = k8scorev1.ProbeHandler{
					TCPSocket: &k8scorev1.TCPSocketAction{
						Port: intstr.FromInt32(int32(probe.GetTcpSocket().Port)),
					},
				}
			default:
				zap.L().Debug("Unsupported probe type. Skipping the probe...")
				ret = nil
			}

			return ret
		}

		if spec.LivenessProbe != nil {
			container.LivenessProbe = getProbe(spec.LivenessProbe)
		}
		if spec.ReadinessProbe != nil {
			container.ReadinessProbe = getProbe(spec.ReadinessProbe)
		}

		for _, e := range spec.Env {
			env := k8scorev1.EnvVar{
				Name: e.Name,
			}
			switch e.Type.(type) {

			case *corev1.Service_Spec_Config_Upstream_Container_Env_Value:
				env.Value = e.GetValue()
				if len(env.Name) == 0 || len(env.Name) > 256 ||
					len(env.Value) == 0 || len(env.Value) > 3000 {
					continue
				}

			case *corev1.Service_Spec_Config_Upstream_Container_Env_FromSecret:

				sec, err := c.octeliumC.CoreC().GetSecret(ctx, &rmetav1.GetOptions{
					Name: e.GetFromSecret(),
				})
				if err != nil {
					return nil, err
				}
				k8sSecName := fmt.Sprintf("svc-env-%s-%s", svc.Metadata.Uid, sec.Metadata.Uid)
				req := &k8scorev1.Secret{
					ObjectMeta: k8smetav1.ObjectMeta{
						Name:      k8sSecName,
						Namespace: ns,
						OwnerReferences: []k8smetav1.OwnerReference{
							*k8smetav1.NewControllerRef(ownerCM, k8scorev1.SchemeGroupVersion.WithKind("ConfigMap")),
						},
					},
					StringData: map[string]string{
						"data": ucorev1.ToSecret(sec).GetValueStr(),
					},

					Type: k8scorev1.SecretTypeOpaque,
				}

				c.addK8sUpstream(ownerCM, k8sUpstreamKindSecret, req.Name)
				if _, err := k8sutils.CreateOrUpdateSecret(ctx, c.k8sC, req); err != nil {
					return nil, err
				}
				env.ValueFrom = &k8scorev1.EnvVarSource{
					SecretKeyRef: &k8scorev1.SecretKeySelector{
						LocalObjectReference: k8scorev1.LocalObjectReference{
							Name: k8sSecName,
						},
						Key: "data",
					},
				}
			case *corev1.Service_Spec_Config_Upstream_Container_Env_KubernetesSecretRef_:
				secretRef := e.GetKubernetesSecretRef()

				env.ValueFrom = &k8scorev1.EnvVarSource{
					SecretKeyRef: &k8scorev1.SecretKeySelector{
						LocalObjectReference: k8scorev1.LocalObjectReference{
							Name: secretRef.Name,
						},
						Key: secretRef.Key,
					},
				}
			}

			if !govalidator.IsASCII(env.Name) {
				continue
			}

			container.Env = append(container.Env, env)
		}
		ret.Containers = append(ret.Containers, container)
	}

	return ret, nil
}

func (c *Controller) getK8sUpstreamService(svc *corev1.Service, cfg *corev1.Service_Spec_Config, ownerCM *k8scorev1.ConfigMap) *k8scorev1.Service {
	labels := c.getK8sUpstreamLabels(svc, cfg.Name)

	spec := cfg.GetUpstream().GetContainer()

	ret := &k8scorev1.Service{
		ObjectMeta: k8smetav1.ObjectMeta{
			Name:      k8sutils.GetSvcK8sUpstreamHostname(svc, cfg.Name),
			Namespace: ns,
			OwnerReferences: []k8smetav1.OwnerReference{
				*k8smetav1.NewControllerRef(ownerCM, k8scorev1.SchemeGroupVersion.WithKind("ConfigMap")),
			},
		},
		Spec: k8scorev1.ServiceSpec{
			Type:     k8scorev1.ServiceTypeClusterIP,
			Selector: labels,
			Ports: func() []k8scorev1.ServicePort {

				ret := []k8scorev1.ServicePort{
					{
						Protocol: func() k8scorev1.Protocol {
							if ucorev1.ToService(svc).L4Type() == corev1.Service_Spec_UDP {
								return k8scorev1.ProtocolUDP
							} else {
								return k8scorev1.ProtocolTCP
							}
						}(),
						Port: int32(spec.Port),
						TargetPort: intstr.IntOrString{
							Type:   intstr.Int,
							IntVal: int32(spec.Port),
						},
					},
				}

				return ret
			}(),
		},
	}

	return ret
}
