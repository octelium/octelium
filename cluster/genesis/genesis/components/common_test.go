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
	"net/netip"
	"testing"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/cluster/common/tests"
	"github.com/octelium/octelium/cluster/common/vutils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	appsv1 "k8s.io/api/apps/v1"
	networkingv1 "k8s.io/api/networking/v1"
	k8smetav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
)

func TestComponents(t *testing.T) {

	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	fakeC := tst.C
	clusterCfg := &corev1.ClusterConfig{
		Metadata: &metav1.Metadata{},
		Spec:     &corev1.ClusterConfig_Spec{},
		Status: &corev1.ClusterConfig_Status{
			Domain: "example.com",
		},
	}

	region := &corev1.Region{
		Metadata: &metav1.Metadata{
			Name: "default",
		},
		Spec:   &corev1.Region_Spec{},
		Status: &corev1.Region_Status{},
	}

	doInstall := func() {
		opts := &CommonOpts{
			K8sC:          fakeC.K8sC,
			ClusterConfig: clusterCfg,
			Region:        region,
		}
		{
			err := CreateGatewayAgent(ctx, opts)
			assert.Nil(t, err)
		}

		{
			err := CreateNocturne(ctx, opts)
			assert.Nil(t, err)
		}

		{
			err := CreateIngress(ctx, opts)
			assert.Nil(t, err)
		}
	}

	doInstall()
	// for upgrades
	doInstall()
}

func TestComponentUpgradesPreserveReplicaCounts(t *testing.T) {
	for _, count := range []int32{0, 1, 3} {
		for _, component := range []struct {
			name        string
			install     func(context.Context, *CommonOpts) error
			deployments []func(*CommonOpts) *appsv1.Deployment
		}{
			{name: "rscserver", install: CreateRscServer, deployments: []func(*CommonOpts) *appsv1.Deployment{getRscServerDeployment}},
			{name: "nocturne", install: CreateNocturne, deployments: []func(*CommonOpts) *appsv1.Deployment{getNocturneDeployment}},
			{name: "octovigil", install: CreateOctovigil, deployments: []func(*CommonOpts) *appsv1.Deployment{getOctovigilDeployment}},
			{name: "ingress", install: CreateIngress, deployments: []func(*CommonOpts) *appsv1.Deployment{getIngressDeployment, getIngressDataPlaneDeployment}},
		} {
			t.Run(fmt.Sprintf("%s/%d", component.name, count), func(t *testing.T) {
				client := fake.NewSimpleClientset()
				opts := &CommonOpts{
					K8sC:          client,
					ClusterConfig: &corev1.ClusterConfig{Metadata: &metav1.Metadata{Name: "default", Uid: "cluster-uid"}, Spec: &corev1.ClusterConfig_Spec{}, Status: &corev1.ClusterConfig_Status{Domain: "example.com"}},
					Region:        &corev1.Region{Metadata: &metav1.Metadata{Name: "default", Uid: "region-uid"}, Spec: &corev1.Region_Spec{}, Status: &corev1.Region_Status{}},
				}
				for _, get := range component.deployments {
					previous := get(opts)
					require.Nil(t, previous.Spec.Replicas)
					previous.UID = types.UID("existing-" + previous.Name)
					previous.ResourceVersion = "1"
					previous.Spec.Replicas = new(count)
					previous.Spec.Template.Spec.Containers[0].Image = "previous-release"
					previous.Status = appsv1.DeploymentStatus{Replicas: count, UpdatedReplicas: count, AvailableReplicas: count}
					require.NoError(t, client.Tracker().Add(previous))
				}
				for range 2 {
					require.NoError(t, component.install(t.Context(), opts))
					for _, get := range component.deployments {
						desired := get(opts)
						current, err := client.AppsV1().Deployments(desired.Namespace).Get(t.Context(), desired.Name, k8smetav1.GetOptions{})
						require.NoError(t, err)
						assert.Equal(t, new(count), current.Spec.Replicas)
						assert.Equal(t, types.UID("existing-"+desired.Name), current.UID)
						assert.Equal(t, desired.Spec.Template.Spec.Containers[0].Image, current.Spec.Template.Spec.Containers[0].Image)
						assert.Nil(t, desired.Spec.Replicas)
					}
				}
			})
		}
	}
}

func TestServiceUpstreamNetworkPolicyIngressIsolation(t *testing.T) {
	policy := getServiceUpstreamNetworkPolicy()
	assert.Equal(t, vutils.K8sNS, policy.Namespace)
	assert.ElementsMatch(t, []networkingv1.PolicyType{
		networkingv1.PolicyTypeIngress, networkingv1.PolicyTypeEgress,
	}, policy.Spec.PolicyTypes)
	selector, err := k8smetav1.LabelSelectorAsSelector(&policy.Spec.PodSelector)
	require.NoError(t, err)
	assert.True(t, selector.Matches(labels.Set(getComponentLabels("svc-k8s-upstream"))))
	assert.False(t, selector.Matches(labels.Set(getComponentLabels("svc"))))

	for _, tc := range []struct {
		name      string
		component string
		namespace string
		app       string
		allowed   bool
	}{
		{name: "vigil", component: "svc", namespace: vutils.K8sNS, app: "octelium", allowed: true},
		{name: "other namespace", component: "svc", namespace: "other", app: "octelium"},
		{name: "wrong application", component: "svc", namespace: vutils.K8sNS, app: "other"},
		{name: "other component", component: "portal", namespace: vutils.K8sNS, app: "octelium"},
		{name: "genesis default", component: "genesis", namespace: "default", app: "octelium", allowed: true},
		{name: "genesis octelium", component: "genesis", namespace: vutils.K8sNS, app: "octelium", allowed: true},
		{name: "genesis wrong application", component: "genesis", namespace: "default", app: "other"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			podLabels := getComponentLabels(tc.component)
			podLabels["app"] = tc.app
			namespaceLabels := labels.Set{"kubernetes.io/metadata.name": tc.namespace}
			allowed := false
			for _, rule := range policy.Spec.Ingress {
				assert.Empty(t, rule.Ports)
				for _, peer := range rule.From {
					require.NotNil(t, peer.PodSelector)
					require.NotNil(t, peer.NamespaceSelector)
					podSelector, err := k8smetav1.LabelSelectorAsSelector(peer.PodSelector)
					require.NoError(t, err)
					namespaceSelector, err := k8smetav1.LabelSelectorAsSelector(peer.NamespaceSelector)
					require.NoError(t, err)
					allowed = allowed || podSelector.Matches(labels.Set(podLabels)) && namespaceSelector.Matches(namespaceLabels)
				}
			}
			assert.Equal(t, tc.allowed, allowed)
		})
	}
}

func TestInstallCommonRepairsNetworkPolicy(t *testing.T) {
	ctx := context.Background()
	desired := getServiceUpstreamNetworkPolicy()
	previous := desired.DeepCopy()
	previous.UID = types.UID("existing-policy")
	previous.ResourceVersion = "1"
	previous.Spec.Ingress = nil
	previous.Spec.Egress = nil
	other := desired.DeepCopy()
	other.Name = "unrelated-policy"
	other.Spec.PodSelector.MatchLabels = map[string]string{"app": "other"}
	client := fake.NewSimpleClientset(previous, other)
	opts := &CommonOpts{K8sC: client}

	for range 2 {
		require.NoError(t, InstallCommon(ctx, opts))
		current, err := client.NetworkingV1().NetworkPolicies(desired.Namespace).Get(ctx, desired.Name, k8smetav1.GetOptions{})
		require.NoError(t, err)
		assert.Equal(t, types.UID("existing-policy"), current.UID)
		assert.Equal(t, desired.Spec, current.Spec)
		untouched, err := client.NetworkingV1().NetworkPolicies(other.Namespace).Get(ctx, other.Name, k8smetav1.GetOptions{})
		require.NoError(t, err)
		assert.Equal(t, other, untouched)
	}
}

func TestServiceUpstreamNetworkPolicyEgressBoundaries(t *testing.T) {
	policy := getServiceUpstreamNetworkPolicy()
	for _, tc := range []struct {
		address string
		allowed bool
	}{
		{address: "8.8.8.8", allowed: true},
		{address: "10.0.0.1"},
		{address: "10.255.255.255"},
		{address: "172.15.255.255", allowed: true},
		{address: "172.16.0.0"},
		{address: "172.31.255.255"},
		{address: "172.32.0.0", allowed: true},
		{address: "192.168.0.1"},
		{address: "192.168.255.255"},
		{address: "100.63.255.255", allowed: true},
		{address: "100.64.0.0"},
		{address: "100.127.255.255"},
		{address: "100.128.0.0", allowed: true},
		{address: "169.254.169.254"},
		{address: "2001:4860:4860::8888", allowed: true},
		{address: "fc00::1"},
		{address: "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"},
	} {
		t.Run(tc.address, func(t *testing.T) {
			addr := netip.MustParseAddr(tc.address)
			allowed := false
			for _, rule := range policy.Spec.Egress {
				assert.Empty(t, rule.Ports)
				for _, peer := range rule.To {
					require.NotNil(t, peer.IPBlock)
					if !netip.MustParsePrefix(peer.IPBlock.CIDR).Contains(addr) {
						continue
					}
					excluded := false
					for _, cidr := range peer.IPBlock.Except {
						excluded = excluded || netip.MustParsePrefix(cidr).Contains(addr)
					}
					allowed = allowed || !excluded
				}
			}
			assert.Equal(t, tc.allowed, allowed)
		})
	}
}
