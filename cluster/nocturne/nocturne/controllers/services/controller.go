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
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"runtime/debug"
	"sync"
	"time"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/common/components"
	"github.com/octelium/octelium/cluster/common/k8sretry"
	"github.com/octelium/octelium/cluster/common/k8sutils"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/common/octeliumc"
	"github.com/octelium/octelium/cluster/common/vutils"
	"github.com/octelium/octelium/cluster/nocturne/nocturne/metricutils"
	"github.com/octelium/octelium/pkg/apiutils/ucorev1"
	"github.com/octelium/octelium/pkg/grpcerr"
	"go.uber.org/zap"
	appsv1 "k8s.io/api/apps/v1"
	k8scorev1 "k8s.io/api/core/v1"
	k8serr "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	k8smetav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/util/workqueue"
)

const (
	reconcileTimeout = 8 * time.Minute
	retryMinInterval = 200 * time.Millisecond
	retryMaxInterval = 2 * time.Minute
)

type Controller struct {
	octeliumC         octeliumc.ClientInterface
	k8sC              kubernetes.Interface
	hasSPIFFE         bool
	spiffeCSIDriver   string
	spiffeTrustDomain string

	queue            workqueue.TypedRateLimitingInterface[string]
	metrics          *metricutils.Reconciler
	k8sUpstreamStore *k8sUpstreamStore

	deletedServicesMu sync.Mutex
	deletedServices   map[string]map[string]*corev1.Service
}

const ns = vutils.K8sNS

func NewController(octeliumC octeliumc.ClientInterface, k8sC kubernetes.Interface) *Controller {
	ret := &Controller{
		octeliumC:         octeliumC,
		k8sC:              k8sC,
		hasSPIFFE:         os.Getenv("OCTELIUM_ENABLE_SPIFFE_CSI") == "true",
		spiffeCSIDriver:   os.Getenv("OCTELIUM_SPIFFE_CSI_DRIVER"),
		spiffeTrustDomain: os.Getenv("OCTELIUM_SPIFFE_TRUST_DOMAIN"),
		queue: workqueue.NewTypedRateLimitingQueue(
			workqueue.NewTypedItemExponentialFailureRateLimiter[string](retryMinInterval, retryMaxInterval)),
		k8sUpstreamStore: newK8sUpstreamStore(k8sC),
		deletedServices:  make(map[string]map[string]*corev1.Service),
	}

	ret.metrics = metricutils.NewReconciler(ucorev1.APIVersion, ucorev1.KindService, ret.queue)

	return ret
}

func (c *Controller) Run(ctx context.Context, workers int) {
	defer c.queue.ShutDown()

	zap.L().Debug("Starting Service controller", zap.Int("workers", workers))

	for range workers {
		go c.runWorker(ctx)
	}

	go c.runResync(ctx)

	<-ctx.Done()
	zap.L().Debug("Service controller shutting down")
}

func (c *Controller) runWorker(ctx context.Context) {
	for {
		svcName, shutdown := c.queue.Get()
		if shutdown || ctx.Err() != nil {
			return
		}

		func() {
			defer c.queue.Done(svcName)

			startedAt := time.Now()
			err := c.doReconcile(ctx, svcName)
			c.metrics.AddResult(ctx, svcName, startedAt, err)
			if err != nil {
				zap.L().Warn("Could not reconcile Service. Trying again...",
					zap.String("svc", svcName),
					zap.Int("attempt", c.queue.NumRequeues(svcName)+1),
					zap.Error(err))
				c.queue.AddRateLimited(svcName)
				return
			}

			c.queue.Forget(svcName)
		}()
	}
}

func (c *Controller) doReconcile(ctx context.Context, svcName string) (err error) {
	defer func() {
		if r := recover(); r != nil {
			metrics.PanicRecoveries.Add(ctx, 1)
			zap.L().Error("Recovered from a panic while reconciling the Service",
				zap.String("svc", svcName),
				zap.Any("panic", r),
				zap.ByteString("stack", debug.Stack()))
			err = fmt.Errorf("Panic while reconciling the Service: %v", r)
		}
	}()

	ctx, cancel := context.WithTimeout(ctx, reconcileTimeout)
	defer cancel()

	return c.reconcile(ctx, svcName)
}

func (c *Controller) OnAdd(ctx context.Context, svc *corev1.Service) error {
	if !ucorev1.ToService(svc).IsInMyRegion() {
		zap.L().Debug("Service is not deployed to this Region. Nothing to be done.",
			zap.String("svc", svc.Metadata.Name))
		return nil
	}

	c.queue.Add(svc.Metadata.Name)

	return nil
}

func (c *Controller) OnUpdate(ctx context.Context, newSvc, oldSvc *corev1.Service) error {
	if !ucorev1.ToService(newSvc).IsInMyRegion() && !ucorev1.ToService(oldSvc).IsInMyRegion() {
		zap.L().Debug("Service does not belong to this Region. Nothing to update",
			zap.String("svc", newSvc.Metadata.Name))
		return nil
	}

	c.queue.Add(newSvc.Metadata.Name)

	return nil
}

func (c *Controller) OnDelete(ctx context.Context, svc *corev1.Service) error {
	if !ucorev1.ToService(svc).IsInMyRegion() {
		return nil
	}

	c.addDeletedService(svc)
	c.queue.Add(svc.Metadata.Name)

	return nil
}

func (c *Controller) addDeletedService(svc *corev1.Service) {
	c.deletedServicesMu.Lock()
	defer c.deletedServicesMu.Unlock()

	name := svc.Metadata.Name
	if c.deletedServices[name] == nil {
		c.deletedServices[name] = make(map[string]*corev1.Service)
	}
	c.deletedServices[name][svc.Metadata.Uid] = svc
}

func (c *Controller) getDeletedServices(name string) map[string]*corev1.Service {
	c.deletedServicesMu.Lock()
	defer c.deletedServicesMu.Unlock()

	return maps.Clone(c.deletedServices[name])
}

func (c *Controller) removeDeletedService(svc *corev1.Service) {
	c.deletedServicesMu.Lock()
	defer c.deletedServicesMu.Unlock()

	name := svc.Metadata.Name
	delete(c.deletedServices[name], svc.Metadata.Uid)
	if len(c.deletedServices[name]) == 0 {
		delete(c.deletedServices, name)
	}
}

func (c *Controller) getCurrentService(ctx context.Context, name string) (*corev1.Service, error) {
	ret, err := c.octeliumC.CoreC().GetService(ctx, &rmetav1.GetOptions{Name: name})
	if grpcerr.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return ret, nil
}

func (c *Controller) reconcile(ctx context.Context, svcName string) error {
	deletedServices := c.getDeletedServices(svcName)

	svc, err := c.getCurrentService(ctx, svcName)
	if err != nil {
		return err
	}

	isStale := svc != nil && deletedServices[svc.Metadata.Uid] != nil
	if isStale {
		svc = nil
	}

	for _, deletedSvc := range deletedServices {
		if err := c.deleteService(ctx, deletedSvc, svc); err != nil {
			return err
		}
	}

	if isStale {
		return errors.New("The current Service is already deleted")
	}

	for _, deletedSvc := range deletedServices {
		c.removeDeletedService(deletedSvc)
	}

	if svc == nil {
		return nil
	}

	if !ucorev1.ToService(svc).IsInMyRegion() {
		return c.deleteOwnerConfigMap(ctx, svc, nil)
	}

	if err := c.deployK8sResources(ctx, svc); err != nil {
		return err
	}

	return c.handleUpdateSessionUpstream(ctx, svc)
}

func (c *Controller) deleteService(ctx context.Context, svc, replacement *corev1.Service) error {
	err := c.deleteOwnerConfigMap(ctx, svc, replacement)
	if err != nil {
		zap.L().Warn("Could not delete svc configMap",
			zap.String("svc", svc.Metadata.Name), zap.Error(err))
	}

	return errors.Join(err, c.handleDeleteSessionUpstream(ctx, svc))
}

func (c *Controller) setOwnerConfigMap(ctx context.Context, svc *corev1.Service) (*k8scorev1.ConfigMap, error) {
	cm := c.getOwnerConfigMap(svc)

	current, err := k8sretry.Read(ctx, func(ctx context.Context) (*k8scorev1.ConfigMap, error) {
		return c.k8sC.CoreV1().ConfigMaps(ns).Get(ctx, cm.Name, k8smetav1.GetOptions{})
	})
	if err != nil && !k8serr.IsNotFound(err) {
		return nil, err
	}

	if err == nil {
		uid := current.Data["uid"]
		if uid == svc.Metadata.Uid {
			return current, nil
		}

		isReplaced, err := c.isServiceReplaced(ctx, svc, uid)
		if err != nil {
			return nil, err
		}
		if isReplaced {
			if err := c.deleteOwnerConfigMap(ctx, svc, nil); err != nil {
				return nil, err
			}
		}
	}

	return k8sutils.CreateOrUpdateConfigMap(ctx, c.k8sC, cm)
}

func (c *Controller) isServiceReplaced(ctx context.Context, svc *corev1.Service, uid string) (bool, error) {
	if uid == "" {
		return false, nil
	}

	previous, err := c.octeliumC.CoreC().GetService(ctx, &rmetav1.GetOptions{Uid: uid})
	if grpcerr.IsNotFound(err) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	if previous.Metadata.Name == svc.Metadata.Name {
		return false, errors.New("The previous Service with the same name still exists")
	}

	return false, nil
}

func (c *Controller) deleteOwnerConfigMap(ctx context.Context, svc, replacement *corev1.Service) error {
	name := k8sutils.GetSvcHostname(svc)

	if replacement != nil {
		cm, err := c.k8sC.CoreV1().ConfigMaps(ns).Get(ctx, name, k8smetav1.GetOptions{})
		if k8serr.IsNotFound(err) {
			return nil
		}
		if err != nil {
			return err
		}
		if cm.Data["uid"] == replacement.Metadata.Uid {
			return nil
		}
	}

	if err := c.k8sC.CoreV1().ConfigMaps(ns).Delete(ctx, name, k8smetav1.DeleteOptions{}); err != nil &&
		!k8serr.IsNotFound(err) {
		return err
	}

	c.k8sUpstreamStore.removeOwner(name)

	return nil
}

func (c *Controller) getSPIFFEEnv() []k8scorev1.EnvVar {
	if !c.hasSPIFFE {
		return nil
	}

	ret := []k8scorev1.EnvVar{
		{
			Name:  "OCTELIUM_ENABLE_SPIFFE_CSI",
			Value: "true",
		},
	}

	if c.spiffeCSIDriver != "" {
		ret = append(ret, k8scorev1.EnvVar{
			Name:  "OCTELIUM_SPIFFE_CSI_DRIVER",
			Value: c.spiffeCSIDriver,
		})
	}
	if c.spiffeTrustDomain != "" {
		ret = append(ret, k8scorev1.EnvVar{
			Name:  "OCTELIUM_SPIFFE_TRUST_DOMAIN",
			Value: c.spiffeTrustDomain,
		})
	}

	return ret
}

func (c *Controller) deployK8sResources(ctx context.Context, svc *corev1.Service) error {

	ownerCM, err := c.setOwnerConfigMap(ctx, svc)
	if err != nil {
		return err
	}

	if err := c.setK8sUpstream(ctx, svc, ownerCM); err != nil {
		return err
	}

	if _, err := k8sutils.SetDeployment(ctx, c.k8sC,
		c.newDeployment(svc, ownerCM)); err != nil {
		return err
	}

	if _, err := k8sutils.SetService(ctx, c.k8sC, c.getK8sService(svc, ownerCM)); err != nil {
		return err
	}

	return nil
}

func (c *Controller) newPodSpec(svc *corev1.Service) k8scorev1.PodSpec {
	return c.newPodSpecVigil(svc)
}

func (c *Controller) newPodSpecVigil(svc *corev1.Service) k8scorev1.PodSpec {
	ret := k8scorev1.PodSpec{
		NodeSelector: func() map[string]string {
			return map[string]string{
				"octelium.com/node-mode-dataplane": "",
			}
		}(),

		SecurityContext: &k8scorev1.PodSecurityContext{
			Sysctls: []k8scorev1.Sysctl{
				{
					Name:  "net.ipv4.ip_unprivileged_port_start",
					Value: "1",
				},
			},
		},

		Volumes: func() []k8scorev1.Volume {
			var ret []k8scorev1.Volume

			if c.hasSPIFFE {
				ret = append(ret, k8sutils.GetSPIFFEVolume(c.spiffeCSIDriver))
			}

			return ret
		}(),

		Containers: []k8scorev1.Container{

			{
				Name:            "vigil",
				Image:           components.GetImage(components.Vigil, ""),
				ImagePullPolicy: k8sutils.GetImagePullPolicy(),
				Resources: k8scorev1.ResourceRequirements{
					Requests: getDefaultRequests(),
					Limits:   getDefaultLimits(),
				},

				LivenessProbe: &k8scorev1.Probe{
					InitialDelaySeconds: 60,
					TimeoutSeconds:      4,
					PeriodSeconds:       30,
					FailureThreshold:    3,
					ProbeHandler: k8scorev1.ProbeHandler{
						GRPC: &k8scorev1.GRPCAction{
							Port: int32(vutils.HealthCheckPortVigil),
						},
					},
				},

				SecurityContext: &k8scorev1.SecurityContext{
					Privileged:               new(false),
					AllowPrivilegeEscalation: new(false),
					ReadOnlyRootFilesystem:   new(true),
					Capabilities: &k8scorev1.Capabilities{
						Drop: []k8scorev1.Capability{
							"ALL",
						},
						Add: []k8scorev1.Capability{
							"NET_BIND_SERVICE",
						},
					},
				},
				Env: append([]k8scorev1.EnvVar{
					{
						Name:  "OCTELIUM_SVC_UID",
						Value: svc.Metadata.Uid,
					},
					{
						Name:  "OCTELIUM_SVC_NAME",
						Value: svc.Metadata.Name,
					},
					{
						Name:  "OCTELIUM_REGION_NAME",
						Value: vutils.GetMyRegionName(),
					},
					{
						Name:  "OCTELIUM_REGION_UID",
						Value: vutils.GetMyRegionUID(),
					},
					{
						Name:  "GOMEMLIMIT",
						Value: getGoMemoryLimit(getDefaultLimits()),
					},
					{
						Name: "OCTELIUM_POD_UID",
						ValueFrom: &k8scorev1.EnvVarSource{
							FieldRef: &k8scorev1.ObjectFieldSelector{
								FieldPath: "metadata.uid",
							},
						},
					},
					{
						Name: "OCTELIUM_POD_NAME",
						ValueFrom: &k8scorev1.EnvVarSource{
							FieldRef: &k8scorev1.ObjectFieldSelector{
								FieldPath: "metadata.name",
							},
						},
					},
				}, c.getSPIFFEEnv()...),
				VolumeMounts: func() []k8scorev1.VolumeMount {
					var ret []k8scorev1.VolumeMount
					if c.hasSPIFFE {
						ret = append(ret, k8sutils.GetSPIFFEVolumeMount())
					}
					return ret
				}(),
			},
		},
	}

	if ucorev1.ToService(svc).IsManagedService() && svc.Status.ManagedService != nil {

		if svc.Status.ManagedService.ImagePullSecret != "" {
			ret.ImagePullSecrets = []k8scorev1.LocalObjectReference{
				{
					Name: svc.Status.ManagedService.ImagePullSecret,
				},
			}
		}

		if svc.Status.ManagedService.Type == "vigil" && svc.Status.ManagedService.Image != "" {
			ret.Containers[0].Image = svc.Status.ManagedService.Image
		} else {
			resources := getManagedResources(svc)

			envVars := append([]k8scorev1.EnvVar{
				{
					Name:  "OCTELIUM_SVC_UID",
					Value: svc.Metadata.Uid,
				},
				{
					Name:  "OCTELIUM_SVC_NAME",
					Value: svc.Metadata.Name,
				},
				{
					Name:  "OCTELIUM_REGION_NAME",
					Value: vutils.GetMyRegionName(),
				},
				{
					Name:  "OCTELIUM_REGION_UID",
					Value: vutils.GetMyRegionUID(),
				},
				{
					Name:  "GOMEMLIMIT",
					Value: getGoMemoryLimit(resources.Limits),
				},
			}, c.getSPIFFEEnv()...)

			if svc.Status.ManagedService.Image != "" {
				ret.Containers = append(ret.Containers, k8scorev1.Container{
					Name:            "managed",
					Image:           svc.Status.ManagedService.Image,
					Command:         svc.Status.ManagedService.Command,
					Args:            svc.Status.ManagedService.Args,
					ImagePullPolicy: k8sutils.GetImagePullPolicy(),
					Env:             envVars,
					SecurityContext: &k8scorev1.SecurityContext{
						Privileged:               new(false),
						AllowPrivilegeEscalation: new(false),
						ReadOnlyRootFilesystem: func() *bool {
							if svc.Status.ManagedService.ReadOnlyFileSystem {
								return new(true)
							}
							return nil
						}(),
						Capabilities: &k8scorev1.Capabilities{
							Drop: []k8scorev1.Capability{"ALL"},
							Add:  []k8scorev1.Capability{"NET_BIND_SERVICE"},
						},
					},
					Resources: resources,
					LivenessProbe: func() *k8scorev1.Probe {
						if svc.Status.ManagedService.HealthCheck != nil {
							switch svc.Status.ManagedService.HealthCheck.Type.(type) {
							case *corev1.Service_Status_ManagedService_HealthCheck_Grpc:
								port := svc.Status.ManagedService.HealthCheck.GetGrpc().Port
								if port <= 0 {
									port = int32(vutils.HealthCheckPortManagedService)
								}

								return &k8scorev1.Probe{
									InitialDelaySeconds: 60,
									TimeoutSeconds:      4,
									PeriodSeconds:       30,
									FailureThreshold:    3,
									ProbeHandler: k8scorev1.ProbeHandler{
										GRPC: &k8scorev1.GRPCAction{
											Port: int32(port),
										},
									},
								}
							}
						}

						switch svc.Status.ManagedService.Type {
						case "apiserver", "authserver", "dnsserver":
						default:
							return nil
						}

						return &k8scorev1.Probe{
							InitialDelaySeconds: 60,
							TimeoutSeconds:      4,
							PeriodSeconds:       30,
							FailureThreshold:    3,
							ProbeHandler: k8scorev1.ProbeHandler{
								GRPC: &k8scorev1.GRPCAction{
									Port: int32(vutils.HealthCheckPortManagedService),
								},
							},
						}
					}(),
					VolumeMounts: func() []k8scorev1.VolumeMount {
						var ret []k8scorev1.VolumeMount
						if c.hasSPIFFE {
							ret = append(ret, k8sutils.GetSPIFFEVolumeMount())
						}

						return ret
					}(),
				})
			}
		}
	}

	return ret
}

func (c *Controller) getPodAnnotations(svc *corev1.Service) map[string]string {
	// Redeploy the Service pod if such fields change

	deployMap := map[string]string{
		"octelium.com/svc-port":  fmt.Sprintf("%d", svc.Status.Port),
		"octelium.com/svc-mode":  svc.Spec.Mode.String(),
		"octelium.com/svc-tls":   fmt.Sprintf("%t", svc.Spec.IsTLS),
		"octelium.com/svc-http2": fmt.Sprintf("%t", ucorev1.ToService(svc).IsListenerHTTP2()),
	}

	deployMapJSON, _ := json.Marshal(deployMap)

	ret := map[string]string{
		"octelium.com/svc-deployment-id": vutils.Sha256SumHex(deployMapJSON),
		"octelium.com/svc-upgrade-uid": func() string {
			if svc.Metadata.SystemLabels == nil {
				return ""
			}

			return svc.Metadata.SystemLabels[vutils.UpgradeIDKey]
		}(),
		"k8s.v1.cni.cncf.io/networks": "octelium/octelium",
	}

	return ret
}

func (c *Controller) newDeployment(svc *corev1.Service, ownerCM *k8scorev1.ConfigMap) *appsv1.Deployment {

	labels := c.getPodLabels(svc)
	podAnnotations := c.getPodAnnotations(svc)

	return &appsv1.Deployment{
		ObjectMeta: k8smetav1.ObjectMeta{
			Name:      k8sutils.GetSvcHostname(svc),
			Namespace: ns,
			OwnerReferences: []k8smetav1.OwnerReference{
				*k8smetav1.NewControllerRef(ownerCM, k8scorev1.SchemeGroupVersion.WithKind("ConfigMap")),
			},
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: func() *int32 {
				if svc.Spec.Deployment == nil || svc.Spec.Deployment.Replicas < 1 {
					return nil
				}

				return new(int32(svc.Spec.Deployment.Replicas))
			}(),
			Selector: &k8smetav1.LabelSelector{
				MatchLabels: labels,
			},
			Template: k8scorev1.PodTemplateSpec{
				ObjectMeta: k8smetav1.ObjectMeta{
					Labels:      labels,
					Annotations: podAnnotations,
				},
				Spec: c.newPodSpec(svc),
			},
		},
	}
}

func (c *Controller) getPodLabels(svc *corev1.Service) map[string]string {
	labels := map[string]string{
		"app":                         "octelium",
		"octelium.com/component-type": "cluster",
		"octelium.com/component":      "svc",
		"octelium.com/svc":            svc.Metadata.Name,
		"octelium.com/namespace":      svc.Status.NamespaceRef.Name,
		"octelium.com/svc-uid":        svc.Metadata.Uid,
	}

	if ucorev1.ToService(svc).IsManagedService() && svc.Status.ManagedService != nil && len(svc.Status.ManagedService.K8SLabels) > 0 {
		for k, v := range svc.Status.ManagedService.K8SLabels {
			labels[k] = v
		}
	}
	return labels
}

func (c *Controller) getK8sService(svc *corev1.Service, ownerCM *k8scorev1.ConfigMap) *k8scorev1.Service {

	svcK8s := &k8scorev1.Service{
		ObjectMeta: k8smetav1.ObjectMeta{
			Name:      k8sutils.GetSvcHostname(svc),
			Namespace: ns,
			OwnerReferences: []k8smetav1.OwnerReference{
				*k8smetav1.NewControllerRef(ownerCM, k8scorev1.SchemeGroupVersion.WithKind("ConfigMap")),
			},
		},
		Spec: k8scorev1.ServiceSpec{
			Type:     k8scorev1.ServiceTypeClusterIP,
			Selector: c.getPodLabels(svc),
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
						Port: int32(ucorev1.ToService(svc).RealPort()),
						TargetPort: intstr.IntOrString{
							Type:   intstr.Int,
							IntVal: int32(ucorev1.ToService(svc).RealPort()),
						},
					},
				}

				return ret
			}(),
		},
	}

	return svcK8s
}

func (c *Controller) getOwnerConfigMap(svc *corev1.Service) *k8scorev1.ConfigMap {
	return &k8scorev1.ConfigMap{
		ObjectMeta: k8smetav1.ObjectMeta{
			Name:      k8sutils.GetSvcHostname(svc),
			Namespace: ns,
		},
		Data: map[string]string{
			"uid": svc.Metadata.Uid,
		},
	}
}

func getDefaultRequests() k8scorev1.ResourceList {
	return k8scorev1.ResourceList{
		k8scorev1.ResourceMemory: resource.MustParse("5Mi"),
		k8scorev1.ResourceCPU:    resource.MustParse("10m"),
	}
}

func getDefaultLimits() k8scorev1.ResourceList {
	return k8scorev1.ResourceList{
		k8scorev1.ResourceMemory: resource.MustParse("700Mi"),
		k8scorev1.ResourceCPU:    resource.MustParse("1200m"),
	}
}

func getManagedResources(svc *corev1.Service) k8scorev1.ResourceRequirements {
	limit := svc.Status.ManagedService.ResourceLimit

	ret := k8scorev1.ResourceRequirements{
		Requests: k8scorev1.ResourceList{
			k8scorev1.ResourceMemory: resource.MustParse("5Mi"),
			k8scorev1.ResourceCPU:    resource.MustParse("10m"),
		},
		Limits: k8sutils.GetDefaultLimits(),
	}
	if limit == nil {
		return ret
	}

	ret.Limits = k8scorev1.ResourceList{
		k8scorev1.ResourceMemory: func() resource.Quantity {
			if limit.Memory != nil && limit.Memory.Megabytes > 0 {
				return resource.MustParse(fmt.Sprintf("%dMi", limit.Memory.Megabytes))
			}
			return resource.MustParse(fmt.Sprintf("%dMi", k8sutils.DefaultLimitMemoryMegabytes))
		}(),
		k8scorev1.ResourceCPU: func() resource.Quantity {
			if limit.Cpu != nil && limit.Cpu.Millicores > 0 {
				return resource.MustParse(fmt.Sprintf("%dm", limit.Cpu.Millicores))
			}
			return resource.MustParse(fmt.Sprintf("%dm", k8sutils.DefaultLimitCPUMillicores))
		}(),
	}

	return ret
}

func getGoMemoryLimit(limits k8scorev1.ResourceList) string {
	return fmt.Sprintf("%d", limits.Memory().Value()/10*9)
}
