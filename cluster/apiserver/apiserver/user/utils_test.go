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

package user

import (
	"testing"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/apis/main/userv1"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/stretchr/testify/assert"
)

func TestServiceTo(t *testing.T) {

	newSvc := func(addrs []*corev1.Service_Status_Address) *corev1.Service {
		return &corev1.Service{
			Metadata: &metav1.Metadata{
				Name: "svc1.default",
			},
			Spec: &corev1.Service_Spec{},
			Status: &corev1.Service_Status{
				PrimaryHostname: "svc1",
				Port:            8080,
				NamespaceRef: &metav1.ObjectReference{
					Name: "default",
				},
				Addresses: addrs,
			},
		}
	}

	{
		ret := ServiceTo(newSvc(nil))
		assert.Equal(t, 0, len(ret.Status.Addresses))
	}

	{
		ret := ServiceTo(newSvc([]*corev1.Service_Status_Address{
			nil,
			{},
			{
				DualStackIP: &metav1.DualStackIP{},
			},
		}))
		assert.Equal(t, 0, len(ret.Status.Addresses))
	}

	{
		ret := ServiceTo(newSvc([]*corev1.Service_Status_Address{
			{
				DualStackIP: &metav1.DualStackIP{
					Ipv4: "1.2.3.4",
					Ipv6: "::1",
				},
			},
			{
				DualStackIP: nil,
			},
			{
				DualStackIP: &metav1.DualStackIP{
					Ipv4: "1.2.3.5",
				},
			},
		}))

		assert.Equal(t, []string{"1.2.3.4", "::1", "1.2.3.5"}, ret.Status.Addresses)
		assert.Equal(t, "svc1", ret.Status.PrimaryHostname)
		assert.Equal(t, uint32(8080), ret.Spec.Port)
	}
}

func TestServiceProjectionIsolation(t *testing.T) {
	svc := &corev1.Service{
		Metadata: &metav1.Metadata{
			Uid: "service-uid", Name: "service.default", DisplayName: "Service", Description: "Description",
			Labels: map[string]string{"private": "label"}, Annotations: map[string]string{"private": "annotation"},
			SpecLabels: map[string]string{"private": "spec-label"}, SystemLabels: map[string]string{"private": "system-label"},
			ResourceVersion: "private-version", ActorOperation: "private-operation",
		},
		Spec: &corev1.Service_Spec{Mode: corev1.Service_Spec_GRPC, Port: 8443, IsTLS: true, IsPublic: true},
		Status: &corev1.Service_Status{
			NamespaceRef:    &metav1.ObjectReference{Name: "default", Uid: "namespace-uid"},
			PrimaryHostname: "service", Port: 8080,
			Addresses: []*corev1.Service_Status_Address{
				{DualStackIP: &metav1.DualStackIP{Ipv4: "100.64.1.16", Ipv6: "fdee::100:10"}},
			},
		},
	}
	before := pbutils.Clone(svc)
	got := ServiceTo(svc)
	assert.Equal(t, &metav1.Metadata{
		Uid: svc.Metadata.Uid, Name: svc.Metadata.Name,
		DisplayName: svc.Metadata.DisplayName, Description: svc.Metadata.Description,
	}, got.Metadata)
	assert.Equal(t, &userv1.Service_Spec{
		Type: userv1.Service_Spec_GRPC, Port: 8080, IsTLS: true, IsPublic: true,
	}, got.Spec)
	assert.Equal(t, []string{"100.64.1.16", "fdee::100:10"}, got.Status.Addresses)
	got.Metadata.DisplayName = "changed"
	got.Status.Addresses[0] = "127.0.0.1"
	got.Spec.Port = 80
	assert.True(t, pbutils.IsEqual(before, svc))
}
