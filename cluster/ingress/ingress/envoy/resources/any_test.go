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

package resources

import (
	"context"
	"fmt"
	"testing"

	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	types "github.com/envoyproxy/go-control-plane/pkg/cache/types"
	cache "github.com/envoyproxy/go-control-plane/pkg/cache/v3"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/anypb"
)

func TestToAny(t *testing.T) {
	vh := &routev3.VirtualHost{Name: "vh", TypedPerFilterConfig: make(map[string]*anypb.Any)}
	for i := range 50 {
		vh.TypedPerFilterConfig[fmt.Sprintf("filter-%d", i)] = &anypb.Any{Value: []byte{byte(i)}}
	}
	first, err := toAny(vh)
	require.Nil(t, err)
	for range 100 {
		ret, err := toAny(vh)
		require.Nil(t, err)
		require.Equal(t, first.Value, ret.Value)
	}
	ret := &routev3.VirtualHost{}
	require.Nil(t, first.UnmarshalTo(ret))
	assert.Len(t, ret.TypedPerFilterConfig, 50)
}

func TestResourcesDeterministic(t *testing.T) {
	req := &GetListenersReq{
		Domain:        "example.com",
		ClusterConfig: &corev1.ClusterConfig{Spec: &corev1.ClusterConfig_Spec{}},
		ServiceList: []*corev1.Service{
			newAPIServerService("octelium-api.default", "/octelium.api.main.core,/octelium.api.main.user"),
			newIngressService("first", "default"),
			newIngressService("second", "default"),
		},
		CertList: []*corev1.Secret{newIngressCertificate(t, "first"), newIngressCertificate(t, "second")},
	}
	getResources := func() [][]byte {
		listeners, err := GetListeners(context.Background(), req)
		require.Nil(t, err)
		routes, err := GetRoutes(context.Background(), req)
		require.Nil(t, err)
		clusters, err := GetClusters(req.Domain, req.ServiceList)
		require.Nil(t, err)
		secrets, err := GetSecrets(req)
		require.Nil(t, err)
		var ret [][]byte
		for _, items := range [][]types.Resource{listeners, routes, clusters, secrets} {
			require.NotEmpty(t, items)
			for _, item := range items {
				b, err := cache.MarshalResource(item)
				require.Nil(t, err)
				ret = append(ret, b)
			}
		}
		return ret
	}
	want := getResources()
	for range 200 {
		require.Equal(t, want, getResources())
	}
}
