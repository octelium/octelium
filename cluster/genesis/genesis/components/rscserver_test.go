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
	"testing"

	"github.com/octelium/octelium/pkg/utils/ldflags"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	appsv1 "k8s.io/api/apps/v1"
	k8smetav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

func TestComponentPodLabels(t *testing.T) {
	opts := newTstNocturneOpts(fake.NewSimpleClientset())

	rscServer := getRscServerDeployment(opts)
	nocturne := getNocturneDeployment(opts)
	octovigil := getOctovigilDeployment(opts)
	ingress := getIngressDeployment(opts)
	ingressDataPlane := getIngressDataPlaneDeployment(opts)
	gwAgent := getGatewayAgentDaemonSet(opts)

	for _, tc := range []struct {
		component string
		selector  *k8smetav1.LabelSelector
		labels    map[string]string
	}{
		{component: componentRscServer, selector: rscServer.Spec.Selector, labels: rscServer.Spec.Template.Labels},
		{component: componentNocturne, selector: nocturne.Spec.Selector, labels: nocturne.Spec.Template.Labels},
		{component: componentOctovigil, selector: octovigil.Spec.Selector, labels: octovigil.Spec.Template.Labels},
		{component: componentIngress, selector: ingress.Spec.Selector, labels: ingress.Spec.Template.Labels},
		{component: componentIngressDataPlane, selector: ingressDataPlane.Spec.Selector, labels: ingressDataPlane.Spec.Template.Labels},
		{component: componentGWAgent, selector: gwAgent.Spec.Selector, labels: gwAgent.Spec.Template.Labels},
	} {
		t.Run(tc.component, func(t *testing.T) {
			assert.Equal(t, map[string]string{
				"app":                         "octelium",
				"octelium.com/component":      tc.component,
				"octelium.com/component-type": "cluster",
			}, tc.selector.MatchLabels)
			assert.Empty(t, tc.selector.MatchExpressions)

			assert.Equal(t, map[string]string{
				"app":                              "octelium",
				"octelium.com/component":           tc.component,
				"octelium.com/component-type":      "cluster",
				"octelium.com/component-namespace": "octelium",
			}, tc.labels)

			selector, err := k8smetav1.LabelSelectorAsSelector(tc.selector)
			require.NoError(t, err)
			assert.True(t, selector.Matches(labels.Set(tc.labels)))
		})
	}
}

func TestRscServerServiceSelector(t *testing.T) {
	opts := newTstNocturneOpts(fake.NewSimpleClientset())
	selector := labels.SelectorFromSet(getRscServerService().Spec.Selector)

	assert.True(t, selector.Matches(labels.Set(getRscServerDeployment(opts).Spec.Template.Labels)))
	assert.False(t, selector.Matches(labels.Set(getComponentLabels(componentRscServer))))

	for _, app := range []string{"octeliumee", "cordium"} {
		extLabels := getComponentLabels(componentRscServer)
		extLabels["octelium.com/app"] = app
		assert.False(t, selector.Matches(labels.Set(extLabels)), app)

		extLabels["octelium.com/component-namespace"] = app
		assert.False(t, selector.Matches(labels.Set(extLabels)), app)
	}
}

func TestCreateRscServerWaitsForRolloutBeforeService(t *testing.T) {
	previousTestMode := ldflags.TestMode
	ldflags.TestMode = "false"
	t.Cleanup(func() { ldflags.TestMode = previousTestMode })

	client := fake.NewSimpleClientset()
	opts := newTstNocturneOpts(client)
	name := getComponentName(componentRscServer)

	previousDeployment := getRscServerDeployment(opts)
	previousDeployment.Spec.Template.Labels = getComponentLabels(componentRscServer)
	previousDeployment.Status = appsv1.DeploymentStatus{Replicas: 1, UpdatedReplicas: 1, AvailableReplicas: 1}
	require.NoError(t, client.Tracker().Add(previousDeployment))

	previousService := getRscServerService()
	previousService.Spec.Selector = getComponentLabels(componentRscServer)
	require.NoError(t, client.Tracker().Add(previousService))

	var events []string
	updated := false
	polls := 0

	client.PrependReactor("*", "deployments", func(action k8stesting.Action) (bool, runtime.Object, error) {
		switch action.GetVerb() {
		case "update":
			updated = true
			events = append(events, "deployment-update")
		case "get":
			if !updated {
				return false, nil, nil
			}
			obj, err := client.Tracker().Get(appsv1.SchemeGroupVersion.WithResource("deployments"), ns, name)
			if err != nil {
				return true, nil, err
			}
			dep := obj.(*appsv1.Deployment).DeepCopy()
			polls++
			if polls == 1 {
				dep.Status = appsv1.DeploymentStatus{Replicas: 2, UpdatedReplicas: 1, AvailableReplicas: 1}
				events = append(events, "deployment-not-ready")
			} else {
				dep.Status = appsv1.DeploymentStatus{Replicas: 1, UpdatedReplicas: 1, AvailableReplicas: 1}
				events = append(events, "deployment-ready")
			}
			return true, dep, nil
		}
		return false, nil, nil
	})

	client.PrependReactor("*", "services", func(action k8stesting.Action) (bool, runtime.Object, error) {
		switch action.GetVerb() {
		case "create", "update":
			events = append(events, "service-"+action.GetVerb())
		}
		return false, nil, nil
	})

	require.NoError(t, CreateRscServer(t.Context(), opts))

	assert.Equal(t, []string{
		"deployment-update",
		"deployment-not-ready",
		"deployment-ready",
		"service-create",
		"service-update",
	}, events)

	dep, err := client.AppsV1().Deployments(ns).Get(t.Context(), name, k8smetav1.GetOptions{})
	require.NoError(t, err)
	assert.Equal(t, getComponentLabels(componentRscServer), dep.Spec.Selector.MatchLabels)
	assert.Equal(t, getComponentPodLabels(componentRscServer), dep.Spec.Template.Labels)

	svc, err := client.CoreV1().Services(ns).Get(t.Context(), name, k8smetav1.GetOptions{})
	require.NoError(t, err)
	assert.Equal(t, getComponentPodLabels(componentRscServer), svc.Spec.Selector)
}
