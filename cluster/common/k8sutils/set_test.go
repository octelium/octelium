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

package k8sutils

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	appsv1 "k8s.io/api/apps/v1"
	k8scorev1 "k8s.io/api/core/v1"
	k8serr "k8s.io/apimachinery/pkg/api/errors"
	k8smetav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

func getTstVerbs(c *fake.Clientset) []string {
	var ret []string
	for _, action := range c.Actions() {
		ret = append(ret, action.GetVerb())
	}
	return ret
}

func TestSetResources(t *testing.T) {
	t.Run("Deployment", func(t *testing.T) {
		want := replicaDeployment(nil, "new")
		testCreateOrUpdateResource(t, &appsv1.Deployment{}, want, SetDeployment, func(got *appsv1.Deployment) {
			assert.Equal(t, want.Spec, got.Spec)
			assert.NotContains(t, got.Annotations, "octelium.com/last-upgrade")
		})
	})
	t.Run("Service", func(t *testing.T) {
		want := &k8scorev1.Service{Spec: k8scorev1.ServiceSpec{Ports: []k8scorev1.ServicePort{{Port: 443}}, Selector: map[string]string{"app": "new"}, Type: k8scorev1.ServiceTypeClusterIP}}
		testCreateOrUpdateResource(t, &k8scorev1.Service{Spec: k8scorev1.ServiceSpec{ClusterIP: "10.0.0.1"}}, want, SetService, func(got *k8scorev1.Service) {
			assert.Equal(t, want.Spec.Ports, got.Spec.Ports)
			assert.Equal(t, want.Spec.Selector, got.Spec.Selector)
			if got.ResourceVersion != "" {
				assert.Equal(t, "10.0.0.1", got.Spec.ClusterIP)
			}
		})
	})
	t.Run("Secret", func(t *testing.T) {
		want := &k8scorev1.Secret{Type: k8scorev1.SecretTypeOpaque, StringData: map[string]string{"key": "new"}}
		testCreateOrUpdateResource(t, &k8scorev1.Secret{}, want, SetSecret, func(got *k8scorev1.Secret) {
			assert.Equal(t, want.StringData, got.StringData)
			assert.Equal(t, want.Type, got.Type)
		})
	})
}

func TestSetDeployment(t *testing.T) {
	ctx := t.Context()

	c := fake.NewSimpleClientset()
	desired := replicaDeployment(nil, "image")
	_, err := SetDeployment(ctx, c, desired)
	require.Nil(t, err)
	assert.Equal(t, []string{"get", "create"}, getTstVerbs(c))

	c.ClearActions()
	_, err = SetDeployment(ctx, c, desired)
	require.Nil(t, err)
	assert.Equal(t, []string{"get"}, getTstVerbs(c))

	stored, err := c.AppsV1().Deployments(desired.Namespace).Get(ctx, desired.Name, k8smetav1.GetOptions{})
	require.Nil(t, err)
	stored.Annotations = map[string]string{"octelium.com/last-upgrade": "2026-01-01T00:00:00Z"}
	stored.Spec.Replicas = new(int32(3))
	stored.Spec.Template.Annotations = map[string]string{
		restartedAtAnnotation: "2026-01-01T00:00:00Z",
		"custom":              "removed",
	}
	stored.Spec.Template.Spec.Containers[0].Image = "changed"
	stored, err = c.AppsV1().Deployments(desired.Namespace).Update(ctx, stored, k8smetav1.UpdateOptions{})
	require.Nil(t, err)

	c.ClearActions()
	for range 2 {
		ret, err := SetDeployment(ctx, c, desired)
		require.Nil(t, err)
		assert.Equal(t, "image", ret.Spec.Template.Spec.Containers[0].Image)
		assert.Equal(t, map[string]string{restartedAtAnnotation: "2026-01-01T00:00:00Z"}, ret.Spec.Template.Annotations)
		assert.Equal(t, int32(3), *ret.Spec.Replicas)
		assert.Equal(t, stored.Annotations, ret.Annotations)
	}
	assert.Equal(t, []string{"get", "update", "get"}, getTstVerbs(c))
	assert.Nil(t, desired.Spec.Template.Annotations)
}

func TestSetResourceErrors(t *testing.T) {
	previous := defaultRetryBackoff
	t.Cleanup(func() { defaultRetryBackoff = previous })
	defaultRetryBackoff = wait.Backoff{Steps: 4, Duration: time.Millisecond}

	for _, tc := range []struct {
		name  string
		verb  string
		isNew bool
		err   func(action k8stesting.Action) error
		fail  bool
	}{
		{"GetUnavailable", "get", false, func(k8stesting.Action) error { return k8serr.NewServiceUnavailable("unavailable") }, false},
		{"GetForbidden", "get", false, func(a k8stesting.Action) error {
			return k8serr.NewForbidden(a.GetResource().GroupResource(), "workload", io.EOF)
		}, true},
		{"CreateRace", "create", true, func(a k8stesting.Action) error {
			return k8serr.NewAlreadyExists(a.GetResource().GroupResource(), "workload")
		}, false},
		{"CreateUncertain", "create", true, func(k8stesting.Action) error { return io.ErrUnexpectedEOF }, false},
		{"CreateInvalid", "create", true, func(k8stesting.Action) error { return k8serr.NewBadRequest("invalid") }, true},
		{"UpdateConflict", "update", false, func(a k8stesting.Action) error {
			return k8serr.NewConflict(a.GetResource().GroupResource(), "workload", io.EOF)
		}, false},
		{"UpdateDeleted", "update", false, func(a k8stesting.Action) error {
			return k8serr.NewNotFound(a.GetResource().GroupResource(), "workload")
		}, false},
		{"UpdateInvalid", "update", false, func(k8stesting.Action) error { return k8serr.NewBadRequest("invalid") }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := fake.NewSimpleClientset()
			if !tc.isNew {
				c = fake.NewSimpleClientset(replicaDeployment(new(int32(2)), "old"))
			}
			count := 0
			c.PrependReactor(tc.verb, "deployments", func(action k8stesting.Action) (bool, runtime.Object, error) {
				count++
				if count > 1 {
					return false, nil, nil
				}
				switch tc.name {
				case "CreateRace", "CreateUncertain":
					require.Nil(t, c.Tracker().Add(replicaDeployment(new(int32(2)), "old")))
				case "UpdateDeleted":
					require.Nil(t, c.Tracker().Delete(action.GetResource(), action.GetNamespace(), "workload"))
				}
				return true, nil, tc.err(action)
			})

			ret, err := SetDeployment(t.Context(), c, replicaDeployment(nil, "new"))
			if tc.fail {
				assert.NotNil(t, err)
				assert.Equal(t, 1, count)
				return
			}
			require.Nil(t, err)
			assert.Equal(t, "new", ret.Spec.Template.Spec.Containers[0].Image)
			if tc.name != "UpdateDeleted" {
				assert.Equal(t, int32(2), *ret.Spec.Replicas)
			}
		})
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	c := fake.NewSimpleClientset()
	_, err := SetDeployment(ctx, c, replicaDeployment(nil, "new"))
	assert.ErrorIs(t, err, context.Canceled)
	assert.Empty(t, c.Actions())
}
