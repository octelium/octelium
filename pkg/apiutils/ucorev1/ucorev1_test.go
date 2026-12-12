// Copyright Octelium Labs, LLC. All rights reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package ucorev1

import (
	"testing"
	"time"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/stretchr/testify/assert"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestServiceAddresses(t *testing.T) {

	{
		svc := ToService(nil)
		assert.Nil(t, svc.Addresses())
		assert.Nil(t, svc.AddressesV4())
		assert.Nil(t, svc.AddressesV6())
		assert.False(t, svc.HasAddresses())
	}

	{
		svc := ToService(&corev1.Service{
			Metadata: &metav1.Metadata{
				Name: "svc1.default",
			},
			Spec: &corev1.Service_Spec{},
		})
		assert.Nil(t, svc.Addresses())
		assert.Nil(t, svc.AddressesV4())
		assert.Nil(t, svc.AddressesV6())
		assert.False(t, svc.HasAddresses())
	}

	{
		svc := ToService(&corev1.Service{
			Metadata: &metav1.Metadata{
				Name: "svc1.default",
			},
			Spec:   &corev1.Service_Spec{},
			Status: &corev1.Service_Status{},
		})
		assert.Nil(t, svc.Addresses())
		assert.Nil(t, svc.AddressesV4())
		assert.Nil(t, svc.AddressesV6())
		assert.False(t, svc.HasAddresses())
	}

	{
		svc := ToService(&corev1.Service{
			Metadata: &metav1.Metadata{
				Name: "svc1.default",
			},
			Spec: &corev1.Service_Spec{},
			Status: &corev1.Service_Status{
				Addresses: []*corev1.Service_Status_Address{},
			},
		})
		assert.Nil(t, svc.Addresses())
		assert.False(t, svc.HasAddresses())
	}

	{
		svc := ToService(&corev1.Service{
			Metadata: &metav1.Metadata{
				Name: "svc1.default",
			},
			Spec: &corev1.Service_Spec{},
			Status: &corev1.Service_Status{
				Addresses: []*corev1.Service_Status_Address{
					nil,
					{},
					{
						DualStackIP: &metav1.DualStackIP{},
					},
				},
			},
		})
		assert.Nil(t, svc.Addresses())
		assert.Nil(t, svc.AddressesV4())
		assert.Nil(t, svc.AddressesV6())
		assert.False(t, svc.HasAddresses())
	}

	{
		svc := ToService(&corev1.Service{
			Metadata: &metav1.Metadata{
				Name: "svc1.default",
			},
			Spec: &corev1.Service_Spec{},
			Status: &corev1.Service_Status{
				Addresses: []*corev1.Service_Status_Address{
					{
						DualStackIP: &metav1.DualStackIP{
							Ipv4: "1.2.3.4",
							Ipv6: "::1",
						},
					},
					nil,
					{
						DualStackIP: nil,
					},
					{
						DualStackIP: &metav1.DualStackIP{
							Ipv4: "1.2.3.5",
						},
					},
					{
						DualStackIP: &metav1.DualStackIP{
							Ipv6: "::2",
						},
					},
				},
			},
		})

		assert.Equal(t, 3, len(svc.Addresses()))
		assert.True(t, svc.HasAddresses())
		assert.Equal(t, []string{"1.2.3.4", "1.2.3.5"}, svc.AddressesV4())
		assert.Equal(t, []string{"::1", "::2"}, svc.AddressesV6())
	}

	{
		svc := ToService(&corev1.Service{
			Metadata: &metav1.Metadata{
				Name: "svc1.default",
			},
			Spec: &corev1.Service_Spec{},
			Status: &corev1.Service_Status{
				Addresses: []*corev1.Service_Status_Address{
					{
						DualStackIP: &metav1.DualStackIP{
							Ipv4: "1.2.3.4",
						},
					},
				},
			},
		})

		assert.True(t, svc.HasAddresses())
		assert.Equal(t, []string{"1.2.3.4"}, svc.AddressesV4())
		assert.Nil(t, svc.AddressesV6())
	}
}

func TestSecretValues(t *testing.T) {

	{
		sec := ToSecret(nil)

		assert.Equal(t, "", sec.GetSpecValueStr())
		assert.Equal(t, "", sec.GetValueStr())
		assert.Empty(t, sec.GetSpecValueBytes())
		assert.Empty(t, sec.GetValueBytes())

		_, _, err := sec.GetCertificateChainAndKey()
		assert.NotNil(t, err)
	}

	{
		sec := ToSecret(&corev1.Secret{})

		assert.Equal(t, "", sec.GetSpecValueStr())
		assert.Equal(t, "", sec.GetValueStr())

		_, _, err := sec.GetCertificateChainAndKey()
		assert.NotNil(t, err)
	}

	{
		sec := ToSecret(&corev1.Secret{
			Metadata: &metav1.Metadata{
				Name: "crt-ns-default",
			},
			Spec: &corev1.Secret_Spec{},
		})

		assert.Equal(t, "", sec.GetSpecValueStr())
		assert.Equal(t, "", sec.GetValueStr())

		_, _, err := sec.GetCertificateChainAndKey()
		assert.NotNil(t, err)
	}

	{
		sec := ToSecret(&corev1.Secret{
			Metadata: &metav1.Metadata{
				Name: "sec1",
			},
			Spec: &corev1.Secret_Spec{
				Data: &corev1.Secret_Spec_Data{
					Type: &corev1.Secret_Spec_Data_Value{
						Value: "spec-value",
					},
				},
			},
			Data: &corev1.Secret_Data{
				Type: &corev1.Secret_Data_ValueBytes{
					ValueBytes: []byte("data-value"),
				},
			},
		})

		assert.Equal(t, "spec-value", sec.GetSpecValueStr())
		assert.Equal(t, "data-value", sec.GetValueStr())

		chain, key, err := sec.GetCertificateChainAndKey()
		assert.Nil(t, err, "%+v", err)
		assert.Equal(t, []byte("spec-value"), chain)
		assert.Equal(t, []byte("data-value"), key)
	}
}

func TestDeviceIsPostureUsable(t *testing.T) {
	now := time.Now()

	getDevice := func() *corev1.Device {
		return &corev1.Device{
			Status: &corev1.Device_Status{
				Binding: &corev1.Device_Status_Binding{
					OwnerRef: &metav1.ObjectReference{Uid: "dm1"},
					State:    corev1.Device_Status_Binding_ACCEPTED,
					Validity: corev1.Device_Status_Binding_VALID,
				},
				Posture: &corev1.Device_Status_Posture{
					ExpiresAt:      timestamppb.New(now.Add(time.Hour)),
					DiskEncryption: corev1.Device_Status_Posture_PASS,
				},
			},
		}
	}

	assert.True(t, ToDevice(getDevice()).IsPostureUsable(now))

	assert.False(t, ToDevice(nil).IsPostureUsable(now))
	assert.False(t, ToDevice(&corev1.Device{}).IsPostureUsable(now))

	{
		dev := getDevice()
		dev.Status.Posture = nil
		assert.False(t, ToDevice(dev).IsPostureUsable(now))
	}

	{
		dev := getDevice()
		dev.Status.Binding = nil
		assert.False(t, ToDevice(dev).IsPostureUsable(now))
	}

	for _, state := range []corev1.Device_Status_Binding_State{
		corev1.Device_Status_Binding_STATE_UNKNOWN,
		corev1.Device_Status_Binding_AMBIGUOUS,
		corev1.Device_Status_Binding_CONFLICT,
	} {
		dev := getDevice()
		dev.Status.Binding.State = state
		assert.False(t, ToDevice(dev).IsPostureUsable(now), "state: %s", state)
	}

	for _, validity := range []corev1.Device_Status_Binding_Validity{
		corev1.Device_Status_Binding_VALIDITY_UNKNOWN,
		corev1.Device_Status_Binding_SUSPENDED,
		corev1.Device_Status_Binding_LOST,
	} {
		dev := getDevice()
		dev.Status.Binding.Validity = validity
		assert.False(t, ToDevice(dev).IsPostureUsable(now), "validity: %s", validity)
	}

	{
		dev := getDevice()
		dev.Status.Posture.ExpiresAt = nil
		assert.False(t, ToDevice(dev).IsPostureUsable(now))
	}

	{
		dev := getDevice()
		dev.Status.Posture.ExpiresAt = timestamppb.New(now)
		assert.False(t, ToDevice(dev).IsPostureUsable(now))
	}

	{
		dev := getDevice()
		dev.Status.Posture.ExpiresAt = timestamppb.New(now.Add(-time.Second))
		assert.False(t, ToDevice(dev).IsPostureUsable(now))
	}
}

func TestServiceUpstreamEndpointsKubeconfig(t *testing.T) {
	getService := func(cfg string) *Service {
		ret := &corev1.Service{}
		assert.Nil(t, pbutils.UnmarshalJSON([]byte(`{
			"metadata": {
				"name": "k8s.default",
				"specLabels": {"k8s-kubeconfig-url-default": "https://stale.example.com:6443"}
			},
			"spec": {"mode": "KUBERNETES", "config": `+cfg+`}
		}`), ret))
		return ToService(ret)
	}

	{
		svc := getService(`{"kubernetes":{"kubeconfig":{"fromSecret":"kubeconfig"}}}`)
		assert.Empty(t, svc.GetAllUpstreamEndpoints())
		assert.Equal(t, 0, svc.UpstreamRealPort())
	}

	for cfg, want := range map[string]string{
		`{"upstream":{"url":"https://k8s.example.com:6443"},"kubernetes":{"kubeconfig":{"fromSecret":"kubeconfig"}}}`:      "https://k8s.example.com:6443",
		`{"upstream":{"container":{"image":"image","port":8080}},"kubernetes":{"kubeconfig":{"fromSecret":"kubeconfig"}}}`: "http://upstream-svc-k8s-default-default:8080",
	} {
		eps := getService(cfg).GetAllUpstreamEndpoints()
		if assert.Equal(t, 1, len(eps), cfg) {
			assert.Equal(t, want, eps[0].Url, cfg)
		}
	}
}

func TestRegionIsDefault(t *testing.T) {
	assert.False(t, ToRegion(nil).IsDefault())
	assert.False(t, ToRegion(&corev1.Region{}).IsDefault())

	assert.True(t, ToRegion(&corev1.Region{
		Metadata: &metav1.Metadata{
			Name: "default",
		},
	}).IsDefault())

	assert.False(t, ToRegion(&corev1.Region{
		Metadata: &metav1.Metadata{
			Name: "region-1",
		},
	}).IsDefault())
}

func TestSessionHasDeviceProof(t *testing.T) {
	binding := &corev1.Device_Status_Binding{Uid: "binding"}

	getSession := func(proof *corev1.Session_Status_DeviceProof) *corev1.Session {
		return &corev1.Session{
			Status: &corev1.Session_Status{
				DeviceProof: proof,
			},
		}
	}

	assert.False(t, ToSession(nil).HasDeviceProof(binding))
	assert.False(t, ToSession(&corev1.Session{}).HasDeviceProof(binding))
	assert.False(t, ToSession(getSession(nil)).HasDeviceProof(binding))
	assert.False(t, ToSession(getSession(&corev1.Session_Status_DeviceProof{})).HasDeviceProof(binding))

	assert.True(t, ToSession(getSession(&corev1.Session_Status_DeviceProof{
		Type: corev1.Session_Status_DeviceProof_HARDWARE_KEY,
	})).HasDeviceProof(binding))
	assert.True(t, ToSession(getSession(&corev1.Session_Status_DeviceProof{
		Type: corev1.Session_Status_DeviceProof_HARDWARE_KEY,
	})).HasDeviceProof(nil), "a hardware key proves the Device and not a Binding")

	assert.True(t, ToSession(getSession(&corev1.Session_Status_DeviceProof{
		Type:       corev1.Session_Status_DeviceProof_PROBE,
		BindingUID: "binding",
	})).HasDeviceProof(binding))
	assert.False(t, ToSession(getSession(&corev1.Session_Status_DeviceProof{
		Type:       corev1.Session_Status_DeviceProof_PROBE,
		BindingUID: "another-binding",
	})).HasDeviceProof(binding))
	assert.False(t, ToSession(getSession(&corev1.Session_Status_DeviceProof{
		Type: corev1.Session_Status_DeviceProof_PROBE,
	})).HasDeviceProof(&corev1.Device_Status_Binding{}))
	assert.False(t, ToSession(getSession(&corev1.Session_Status_DeviceProof{
		Type:       corev1.Session_Status_DeviceProof_PROBE,
		BindingUID: "binding",
	})).HasDeviceProof(nil))

	assert.True(t, ToSession(getSession(&corev1.Session_Status_DeviceProof{
		Type:       corev1.Session_Status_DeviceProof_VENDOR_SIGNED,
		BindingUID: "binding",
	})).HasDeviceProof(binding))
	assert.False(t, ToSession(getSession(&corev1.Session_Status_DeviceProof{
		Type:       corev1.Session_Status_DeviceProof_VENDOR_SIGNED,
		BindingUID: "another-binding",
	})).HasDeviceProof(binding))
}

func TestSessionGetDeviceAssurance(t *testing.T) {
	getBinding := func(assurance corev1.Device_Status_Binding_Assurance) *corev1.Device_Status_Binding {
		return &corev1.Device_Status_Binding{Uid: "binding", Assurance: assurance}
	}

	getSession := func(proofType corev1.Session_Status_DeviceProof_Type, bindingUID string) *corev1.Session {
		return &corev1.Session{
			Status: &corev1.Session_Status{
				DeviceProof: &corev1.Session_Status_DeviceProof{
					Type:       proofType,
					BindingUID: bindingUID,
				},
			},
		}
	}

	assert.Equal(t, corev1.Device_Status_Binding_ASSURANCE_UNKNOWN, ToSession(nil).GetDeviceAssurance(nil))

	probe := getSession(corev1.Session_Status_DeviceProof_PROBE, "binding")
	signed := getSession(corev1.Session_Status_DeviceProof_VENDOR_SIGNED, "binding")
	staleSigned := getSession(corev1.Session_Status_DeviceProof_VENDOR_SIGNED, "another-binding")
	hardwareKey := getSession(corev1.Session_Status_DeviceProof_HARDWARE_KEY, "")

	for _, tc := range []struct {
		sess      *corev1.Session
		assurance corev1.Device_Status_Binding_Assurance
		want      corev1.Device_Status_Binding_Assurance
	}{
		{nil, corev1.Device_Status_Binding_OWNER_ONLY, corev1.Device_Status_Binding_OWNER_ONLY},
		{nil, corev1.Device_Status_Binding_IDENTIFIER, corev1.Device_Status_Binding_IDENTIFIER},
		{nil, corev1.Device_Status_Binding_PROVIDER_ID, corev1.Device_Status_Binding_IDENTIFIER},
		{nil, corev1.Device_Status_Binding_SIGNED, corev1.Device_Status_Binding_IDENTIFIER},
		{nil, corev1.Device_Status_Binding_HARDWARE, corev1.Device_Status_Binding_IDENTIFIER},

		{staleSigned, corev1.Device_Status_Binding_SIGNED, corev1.Device_Status_Binding_IDENTIFIER},

		{probe, corev1.Device_Status_Binding_IDENTIFIER, corev1.Device_Status_Binding_IDENTIFIER},
		{probe, corev1.Device_Status_Binding_PROVIDER_ID, corev1.Device_Status_Binding_PROVIDER_ID},
		{probe, corev1.Device_Status_Binding_SIGNED, corev1.Device_Status_Binding_PROVIDER_ID},
		{probe, corev1.Device_Status_Binding_HARDWARE, corev1.Device_Status_Binding_PROVIDER_ID},

		{signed, corev1.Device_Status_Binding_PROVIDER_ID, corev1.Device_Status_Binding_PROVIDER_ID},
		{signed, corev1.Device_Status_Binding_SIGNED, corev1.Device_Status_Binding_SIGNED},
		{signed, corev1.Device_Status_Binding_HARDWARE, corev1.Device_Status_Binding_SIGNED},

		{hardwareKey, corev1.Device_Status_Binding_OWNER_ONLY, corev1.Device_Status_Binding_OWNER_ONLY},
		{hardwareKey, corev1.Device_Status_Binding_SIGNED, corev1.Device_Status_Binding_SIGNED},
		{hardwareKey, corev1.Device_Status_Binding_HARDWARE, corev1.Device_Status_Binding_HARDWARE},
	} {
		assert.Equal(t, tc.want, ToSession(tc.sess).GetDeviceAssurance(getBinding(tc.assurance)), "%+v", tc)
	}
}

func TestDeviceBindingStoredWithConfidence(t *testing.T) {
	ret := &corev1.Device{}
	assert.Nil(t, pbutils.UnmarshalJSON([]byte(`{
		"status": {
			"binding": {
				"uid": "binding",
				"confidence": "HIGH",
				"evidence": ["OWNER_EMAIL", "SERIAL_NUMBER"]
			}
		}
	}`), ret))

	assert.Equal(t, "binding", ret.Status.Binding.Uid)
	assert.Equal(t, corev1.Device_Status_Binding_ASSURANCE_UNKNOWN, ret.Status.Binding.Assurance)
	assert.False(t, ret.Status.Binding.IsOwnerMatched)
	assert.Equal(t, 2, len(ret.Status.Binding.Evidence))
}

func TestDevicePostureStoredBeforeRedesign(t *testing.T) {
	ret := &corev1.Device{}
	assert.Nil(t, pbutils.UnmarshalJSON([]byte(`{
		"status": {
			"posture": {
				"diskEncryption": "PASS",
				"mobileIntegrity": "FAIL",
				"signals": {"x.jamf.sip": "PASS"}
			}
		}
	}`), ret))

	assert.Equal(t, corev1.Device_Status_Posture_PASS, ret.Status.Posture.DiskEncryption)
	assert.Equal(t, corev1.Device_Status_Posture_SIGNAL_STATE_UNKNOWN, ret.Status.Posture.OsIntegrity)
}

func TestIsRiskUsable(t *testing.T) {
	now := time.Now()

	assert.False(t, IsRiskUsable(nil, now))
	assert.False(t, IsRiskUsable(&corev1.RiskState{
		ExpiresAt: timestamppb.New(now.Add(time.Hour)),
	}, now))
	assert.False(t, IsRiskUsable(&corev1.RiskState{
		Level: corev1.RiskState_HIGH,
	}, now))
	assert.False(t, IsRiskUsable(&corev1.RiskState{
		Level:     corev1.RiskState_HIGH,
		ExpiresAt: timestamppb.New(now),
	}, now))
	assert.False(t, IsRiskUsable(&corev1.RiskState{
		Level:     corev1.RiskState_HIGH,
		ExpiresAt: &timestamppb.Timestamp{Nanos: -1},
	}, now))
	assert.True(t, IsRiskUsable(&corev1.RiskState{
		Level:     corev1.RiskState_HIGH,
		ExpiresAt: timestamppb.New(now.Add(time.Second)),
	}, now))
}

func TestGetEffectiveUserAndSession(t *testing.T) {
	now := time.Now()

	assert.Nil(t, GetEffectiveUser(nil, now))
	assert.Nil(t, GetEffectiveSession(nil, now))

	{
		usr := &corev1.User{Status: &corev1.User_Status{}}
		assert.True(t, GetEffectiveUser(usr, now) == usr)
	}

	{
		usr := &corev1.User{
			Status: &corev1.User_Status{
				Risk: &corev1.RiskState{
					Level:     corev1.RiskState_HIGH,
					ExpiresAt: timestamppb.New(now.Add(time.Minute)),
				},
			},
		}
		assert.True(t, GetEffectiveUser(usr, now) == usr)

		ret := GetEffectiveUser(usr, now.Add(time.Minute))
		assert.False(t, ret == usr)
		assert.Nil(t, ret.Status.Risk)
		assert.NotNil(t, usr.Status.Risk)
	}

	{
		sess := &corev1.Session{
			Status: &corev1.Session_Status{
				IsLocked: true,
				Risk: &corev1.RiskState{
					Level:     corev1.RiskState_MEDIUM,
					ExpiresAt: timestamppb.New(now.Add(time.Minute)),
				},
			},
		}
		assert.True(t, GetEffectiveSession(sess, now) == sess)

		ret := GetEffectiveSession(sess, now.Add(time.Hour))
		assert.False(t, ret == sess)
		assert.Nil(t, ret.Status.Risk)
		assert.True(t, ret.Status.IsLocked)
		assert.NotNil(t, sess.Status.Risk)
	}
}
