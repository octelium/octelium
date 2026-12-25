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
	"errors"
	"fmt"
	"testing"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/cluster/common/k8sutils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	appsv1 "k8s.io/api/apps/v1"
	k8scorev1 "k8s.io/api/core/v1"
	k8serr "k8s.io/apimachinery/pkg/api/errors"
	k8smetav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	k8stesting "k8s.io/client-go/testing"
)

func TestK8sUpstreamStore(t *testing.T) {
	ctx := t.Context()
	k8sC := newTstK8sClient()
	newMeta := func(name, owner string) k8smetav1.ObjectMeta {
		cm := &k8scorev1.ConfigMap{ObjectMeta: k8smetav1.ObjectMeta{Name: owner, UID: "owner-uid"}}
		return k8smetav1.ObjectMeta{
			Name: name, Namespace: ns,
			OwnerReferences: []k8smetav1.OwnerReference{
				*k8smetav1.NewControllerRef(cm, k8scorev1.SchemeGroupVersion.WithKind("ConfigMap")),
			},
		}
	}

	deps := []*appsv1.Deployment{}
	for i := range 7 {
		deps = append(deps, &appsv1.Deployment{ObjectMeta: newMeta(fmt.Sprintf("upstream-svc-a-default-%d", i), "svc-a-default")})
	}
	deps = append(deps,
		&appsv1.Deployment{ObjectMeta: newMeta("svc-a-default", "svc-a-default")},
		&appsv1.Deployment{ObjectMeta: newMeta("upstream-svc-b-default-cfg", "svc-c-default")},
		&appsv1.Deployment{ObjectMeta: k8smetav1.ObjectMeta{Name: "octelium-nocturne", Namespace: ns}},
	)
	var limits []int64
	k8sC.PrependReactor("list", "deployments", func(action k8stesting.Action) (bool, runtime.Object, error) {
		opts := action.(k8stesting.ListActionImpl).ListOptions
		limits = append(limits, opts.Limit)
		start := 0
		if opts.Continue != "" {
			_, err := fmt.Sscan(opts.Continue, &start)
			assert.Nil(t, err)
		}
		ret := &appsv1.DeploymentList{}
		for idx := start; idx < min(start+3, len(deps)); idx++ {
			ret.Items = append(ret.Items, *deps[idx])
		}
		if start+3 < len(deps) {
			ret.Continue = fmt.Sprint(start + 3)
		}
		return true, ret, nil
	})
	_, err := k8sC.CoreV1().Services(ns).Create(ctx,
		&k8scorev1.Service{ObjectMeta: newMeta("upstream-svc-a-default-0", "svc-a-default")}, k8smetav1.CreateOptions{})
	require.Nil(t, err)
	for _, name := range []string{"svc-env-uid-secret", "regcred-uid-secret", "custom"} {
		_, err := k8sC.CoreV1().Secrets(ns).Create(ctx,
			&k8scorev1.Secret{ObjectMeta: newMeta(name, "svc-a-default")}, k8smetav1.CreateOptions{})
		require.Nil(t, err)
	}

	errTst := errors.New("could not list")
	fail := true
	k8sC.PrependReactor("list", "secrets", func(action k8stesting.Action) (bool, runtime.Object, error) {
		return fail, nil, errTst
	})

	store := newK8sUpstreamStore(k8sC)
	added := k8sUpstreamResource{kind: k8sUpstreamKindSecret, name: "svc-env-uid-added"}
	store.add("svc-a-default", added)
	_, err = store.list(ctx, "svc-a-default")
	assert.ErrorIs(t, err, errTst)
	fail = false

	want := []k8sUpstreamResource{}
	for i := range 7 {
		want = append(want, k8sUpstreamResource{kind: k8sUpstreamKindDeployment, name: fmt.Sprintf("upstream-svc-a-default-%d", i)})
	}
	want = append(want,
		k8sUpstreamResource{kind: k8sUpstreamKindService, name: "upstream-svc-a-default-0"},
		k8sUpstreamResource{kind: k8sUpstreamKindSecret, name: "regcred-uid-secret"},
		added,
		k8sUpstreamResource{kind: k8sUpstreamKindSecret, name: "svc-env-uid-secret"},
	)
	got, err := store.list(ctx, "svc-a-default")
	require.Nil(t, err)
	assert.Equal(t, want, got)
	for _, limit := range limits {
		assert.Positive(t, limit)
	}

	k8sC.ClearActions()
	for _, name := range []string{"svc-b-default", "svc-c-default", "unknown"} {
		got, err := store.list(ctx, name)
		require.Nil(t, err)
		assert.Empty(t, got)
	}
	assert.Empty(t, k8sC.Actions())

	for _, rsc := range want[1:] {
		store.remove("svc-a-default", rsc)
	}
	store.remove("unknown", added)
	got, err = store.list(ctx, "svc-a-default")
	require.Nil(t, err)
	assert.Equal(t, want[:1], got)
	store.removeOwner("svc-a-default")
	assert.Empty(t, store.items)
}

func TestK8sUpstreamCleanupAfterRestart(t *testing.T) {
	ctx := t.Context()
	t.Setenv("OCTELIUM_REGION_NAME", "default")
	c, svc, _, k8sC := newTstUpstreamController(t)
	secretC := c.octeliumC.CoreC()
	svcs := newTstServices()
	newController := func() *Controller {
		coreC := svcs.getOcteliumC().coreC.(*fakeCoreC)
		coreC.ResourceServiceClient = secretC
		return NewController(&fakeOcteliumC{coreC: coreC}, k8sC)
	}
	other := newTstNamedService("other.default", "other-uid")
	other.Spec.Config = newTstContainerConfig("default")
	setTstUpstreamSecret(other.Spec.Config, "shared")
	svc.Spec.Config = newTstContainerConfig("default")
	setTstUpstreamSecret(svc.Spec.Config, "shared")
	svc.Spec.DynamicConfig = &corev1.Service_Spec_DynamicConfig{Configs: []*corev1.Service_Spec_Config{newTstContainerConfig("removed")}}
	setTstUpstreamSecret(svc.Spec.DynamicConfig.Configs[0], "removed")

	c = newController()
	for _, itm := range []*corev1.Service{svc, other} {
		svcs.set(itm)
		require.Nil(t, doTstAdd(ctx, c, itm))
	}
	getNames := func() []string {
		var ret []string
		deps, err := k8sC.AppsV1().Deployments(ns).List(ctx, k8smetav1.ListOptions{})
		require.Nil(t, err)
		for _, itm := range deps.Items {
			ret = append(ret, "deployment/"+itm.Name)
		}
		services, err := k8sC.CoreV1().Services(ns).List(ctx, k8smetav1.ListOptions{})
		require.Nil(t, err)
		for _, itm := range services.Items {
			ret = append(ret, "service/"+itm.Name)
		}
		secrets, err := k8sC.CoreV1().Secrets(ns).List(ctx, k8smetav1.ListOptions{})
		require.Nil(t, err)
		for _, itm := range secrets.Items {
			ret = append(ret, "secret/"+itm.Name)
		}
		return ret
	}
	before := getNames()
	assert.Len(t, before, 16)

	svc.Spec.DynamicConfig = nil
	svcs.set(svc)
	c = newController()
	require.Nil(t, doTstAdd(ctx, c, svc))
	require.Nil(t, doTstAdd(ctx, c, other))
	removed := k8sutils.GetSvcK8sUpstreamHostname(svc, "removed")
	assert.ElementsMatch(t, before, append(getNames(),
		"deployment/"+removed, "service/"+removed,
		fmt.Sprintf("secret/svc-env-%s-removed-uid", svc.Metadata.Uid),
		fmt.Sprintf("secret/regcred-%s-removed-uid", svc.Metadata.Uid)))

	svcs.delete(svc.Metadata.Name)
	require.Nil(t, doTstDelete(ctx, c, svc))
	_, err := k8sC.CoreV1().ConfigMaps(ns).Get(ctx, k8sutils.GetSvcHostname(svc), k8smetav1.GetOptions{})
	assert.True(t, k8serr.IsNotFound(err))
	assert.Len(t, c.k8sUpstreamStore.items, 1)
	assert.NotEmpty(t, c.k8sUpstreamStore.items[k8sutils.GetSvcHostname(other)])
}
