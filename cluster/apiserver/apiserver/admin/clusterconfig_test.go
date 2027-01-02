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

package admin

import (
	"bytes"
	"context"
	"fmt"
	"image"
	"image/png"
	"slices"
	"strings"
	"testing"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/cluster/common/loginicon"
	"github.com/octelium/octelium/cluster/common/tests"
	utils_cert "github.com/octelium/octelium/pkg/utils/cert"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	"github.com/stretchr/testify/assert"
)

func getTestClusterConfig(ctx context.Context, t *testing.T, srv *Server) *corev1.ClusterConfig {
	cc, err := srv.GetClusterConfig(ctx, &corev1.GetClusterConfigRequest{})
	assert.Nil(t, err, "%+v", err)
	cc.Status = nil
	return cc
}

func getTestCondition() *corev1.Condition {
	return &corev1.Condition{
		Type: &corev1.Condition_MatchAny{
			MatchAny: true,
		},
	}
}

func TestIsValidDNSServer(t *testing.T) {
	for _, server := range []string{
		"dns.example.com",
		"1.1.1.1",
		"2606:4700:4700::1111",
		"dns://dns.example.com",
		"udp://1.1.1.1:5353",
		"tls://[2606:4700:4700::1111]:853",
	} {
		assert.True(t, isValidDNSServer(server), server)
	}

	for _, server := range []string{
		"",
		"https://dns.example.com",
		"udp://dns.example.com:65536",
		"tls://dns.example.com/path",
		"dns://user@dns.example.com",
	} {
		assert.False(t, isValidDNSServer(server), server)
	}
}

func TestClusterConfig(t *testing.T) {
	ctx := context.Background()
	tst, err := tests.Initialize(nil)
	assert.Nil(t, err, "%+v", err)
	t.Cleanup(func() {
		tst.Destroy()
	})

	srv, err := NewServer(ctx, &Opts{
		OcteliumC: tst.C.OcteliumC,
	})
	assert.Nil(t, err)

	cc, err := srv.GetClusterConfig(ctx, &corev1.GetClusterConfigRequest{})
	assert.Nil(t, err)

	assert.Nil(t, cc.Spec.Device)

	cc.Status = nil

	maxPerUser := uint32(utilrand.GetRandomRangeMath(1, 100))
	cc.Spec.Device = &corev1.ClusterConfig_Spec_Device{
		Human: &corev1.ClusterConfig_Spec_Device_Human{
			MaxPerUser:   maxPerUser,
			DefaultState: corev1.Device_Spec_PENDING,
		},
		Workload: &corev1.ClusterConfig_Spec_Device_Workload{
			MaxPerUser:   maxPerUser,
			DefaultState: corev1.Device_Spec_ACTIVE,
		},
	}

	cc.Spec.Session = &corev1.ClusterConfig_Spec_Session{
		Human: &corev1.ClusterConfig_Spec_Session_Human{
			ClientDuration: &metav1.Duration{
				Type: &metav1.Duration_Hours{Hours: 8},
			},
			ClientlessDuration: &metav1.Duration{
				Type: &metav1.Duration_Hours{Hours: 4},
			},
			AccessTokenDuration: &metav1.Duration{
				Type: &metav1.Duration_Minutes{Minutes: 30},
			},
			RefreshTokenDuration: &metav1.Duration{
				Type: &metav1.Duration_Hours{Hours: 12},
			},
			MaxPerUser:   maxPerUser,
			DefaultState: corev1.Session_Spec_ACTIVE,
		},
		Workload: &corev1.ClusterConfig_Spec_Session_Workload{
			ClientDuration: &metav1.Duration{
				Type: &metav1.Duration_Hours{Hours: 8},
			},
			ClientlessDuration: &metav1.Duration{
				Type: &metav1.Duration_Hours{Hours: 4},
			},
			AccessTokenDuration: &metav1.Duration{
				Type: &metav1.Duration_Minutes{Minutes: 30},
			},
			RefreshTokenDuration: &metav1.Duration{
				Type: &metav1.Duration_Hours{Hours: 12},
			},
			MaxPerUser:   maxPerUser,
			DefaultState: corev1.Session_Spec_PENDING,
		},
	}

	cc.Spec.Ingress = &corev1.ClusterConfig_Spec_Ingress{
		UseForwardedForHeader: true,
		XffNumTrustedHops:     2,
	}

	cc.Spec.Gateway = &corev1.ClusterConfig_Spec_Gateway{
		WireguardKeyRotationDuration: &metav1.Duration{
			Type: &metav1.Duration_Hours{Hours: 24},
		},
	}

	cc.Spec.Dns = &corev1.ClusterConfig_Spec_DNS{
		FallbackZone: &corev1.ClusterConfig_Spec_DNS_Zone{
			Servers: []string{"8.8.8.8", "dns.example.com"},
			CacheDuration: &metav1.Duration{
				Type: &metav1.Duration_Minutes{Minutes: 5},
			},
		},
	}

	cc.Spec.Authenticator = &corev1.ClusterConfig_Spec_Authenticator{
		EnablePasskeyLogin: true,
		DefaultState:       corev1.Authenticator_Spec_ACTIVE,
		Fido: &corev1.ClusterConfig_Spec_Authenticator_FIDO{
			AttestationConveyancePreference: corev1.ClusterConfig_Spec_Authenticator_FIDO_DIRECT,
		},
		AuthenticationEnforcementRules: []*corev1.ClusterConfig_Spec_Authenticator_EnforcementRule{
			{
				Condition: getTestCondition(),
				Effect:    corev1.ClusterConfig_Spec_Authenticator_EnforcementRule_ENFORCE,
			},
		},
		RegistrationEnforcementRules: []*corev1.ClusterConfig_Spec_Authenticator_EnforcementRule{
			{
				Condition: getTestCondition(),
				Effect:    corev1.ClusterConfig_Spec_Authenticator_EnforcementRule_RECOMMEND,
			},
		},
		PostAuthenticationRules: []*corev1.ClusterConfig_Spec_Authenticator_Rule{
			{
				Name:      utilrand.GetRandomStringCanonical(8),
				Condition: getTestCondition(),
				Effect:    corev1.ClusterConfig_Spec_Authenticator_Rule_ALLOW,
			},
		},
	}

	cc, err = srv.UpdateClusterConfig(ctx, cc)
	assert.Nil(t, err, "%+v", err)

	assert.Equal(t, maxPerUser, cc.Spec.Device.Human.MaxPerUser)
	assert.Equal(t, corev1.Device_Spec_PENDING, cc.Spec.Device.Human.DefaultState)
	assert.Equal(t, maxPerUser, cc.Spec.Device.Workload.MaxPerUser)
	assert.Equal(t, maxPerUser, cc.Spec.Session.Human.MaxPerUser)
	assert.Equal(t, corev1.Session_Spec_PENDING, cc.Spec.Session.Workload.DefaultState)
	assert.Equal(t, int32(2), cc.Spec.Ingress.XffNumTrustedHops)
	assert.True(t, cc.Spec.Ingress.UseForwardedForHeader)
	assert.Equal(t, 2, len(cc.Spec.Dns.FallbackZone.Servers))
	assert.True(t, cc.Spec.Authenticator.EnablePasskeyLogin)
	assert.Equal(t, corev1.ClusterConfig_Spec_Authenticator_FIDO_DIRECT,
		cc.Spec.Authenticator.Fido.AttestationConveyancePreference)
	assert.Equal(t, "default", cc.Metadata.Name)

	{
		cc.Spec.Ingress.XffNumTrustedHops = -1
		_, err = srv.UpdateClusterConfig(ctx, cc)
		assert.NotNil(t, err)
		cc.Spec.Ingress.XffNumTrustedHops = 2
	}

	{
		cc.Spec.Device.Human.DefaultState = corev1.Device_Spec_REJECTED
		_, err = srv.UpdateClusterConfig(ctx, cc)
		assert.NotNil(t, err)
		cc.Spec.Device.Human.DefaultState = corev1.Device_Spec_PENDING
	}

	{
		_, err = srv.UpdateClusterConfig(ctx, &corev1.ClusterConfig{
			Metadata: cc.Metadata,
		})
		assert.NotNil(t, err)
	}

	{
		cc, err = srv.UpdateClusterConfig(ctx, cc)
		assert.Nil(t, err, "%+v", err)
		assert.Equal(t, int32(2), cc.Spec.Ingress.XffNumTrustedHops)
	}
}

func TestValidateClusterConfig(t *testing.T) {
	ctx := context.Background()
	tst, err := tests.Initialize(nil)
	assert.Nil(t, err, "%+v", err)
	t.Cleanup(func() {
		tst.Destroy()
	})

	srv, err := NewServer(ctx, &Opts{
		OcteliumC: tst.C.OcteliumC,
	})
	assert.Nil(t, err)

	secret, err := srv.CreateSecret(ctx, &corev1.Secret{
		Metadata: &metav1.Metadata{
			Name: utilrand.GetRandomStringCanonical(8),
		},
		Spec: &corev1.Secret_Spec{},
		Data: &corev1.Secret_Data{
			Type: &corev1.Secret_Data_Value{
				Value: utilrand.GetRandomString(32),
			},
		},
	})
	assert.Nil(t, err, "%+v", err)

	policy, err := srv.CreatePolicy(ctx, &corev1.Policy{
		Metadata: &metav1.Metadata{
			Name: utilrand.GetRandomStringCanonical(8),
		},
		Spec: &corev1.Policy_Spec{
			Rules: []*corev1.Policy_Spec_Rule{
				{
					Condition: getTestCondition(),
					Effect:    corev1.Policy_Spec_Rule_ALLOW,
				},
			},
		},
	})
	assert.Nil(t, err, "%+v", err)

	t.Run("common", func(t *testing.T) {
		{
			cc := getTestClusterConfig(ctx, t, srv)
			assert.Nil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec = nil
			assert.NotNil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Metadata = nil
			assert.NotNil(t, srv.validateClusterConfig(ctx, cc))
		}
	})

	t.Run("session", func(t *testing.T) {
		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Session = nil
			assert.Nil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Session = &corev1.ClusterConfig_Spec_Session{}
			assert.Nil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Session = &corev1.ClusterConfig_Spec_Session{
				Human: &corev1.ClusterConfig_Spec_Session_Human{
					ClientDuration: &metav1.Duration{
						Type: &metav1.Duration_Hours{Hours: 8},
					},
					ClientlessDuration: &metav1.Duration{
						Type: &metav1.Duration_Hours{Hours: 4},
					},
					AccessTokenDuration: &metav1.Duration{
						Type: &metav1.Duration_Minutes{Minutes: 15},
					},
					RefreshTokenDuration: &metav1.Duration{
						Type: &metav1.Duration_Hours{Hours: 24},
					},
					MaxPerUser:   ccMaxSessionsPerUser,
					DefaultState: corev1.Session_Spec_ACTIVE,
				},
				Workload: &corev1.ClusterConfig_Spec_Session_Workload{
					MaxPerUser:   1,
					DefaultState: corev1.Session_Spec_PENDING,
				},
			}
			assert.Nil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Session = &corev1.ClusterConfig_Spec_Session{
				Human: &corev1.ClusterConfig_Spec_Session_Human{
					MaxPerUser: ccMaxSessionsPerUser + 1,
				},
			}
			assert.NotNil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Session = &corev1.ClusterConfig_Spec_Session{
				Workload: &corev1.ClusterConfig_Spec_Session_Workload{
					MaxPerUser: ccMaxSessionsPerUser + 1,
				},
			}
			assert.NotNil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Session = &corev1.ClusterConfig_Spec_Session{
				Human: &corev1.ClusterConfig_Spec_Session_Human{
					DefaultState: corev1.Session_Spec_REJECTED,
				},
			}
			assert.NotNil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Session = &corev1.ClusterConfig_Spec_Session{
				Workload: &corev1.ClusterConfig_Spec_Session_Workload{
					DefaultState: corev1.Session_Spec_State(1000),
				},
			}
			assert.NotNil(t, srv.validateClusterConfig(ctx, cc))
		}

	})

	t.Run("device", func(t *testing.T) {
		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Device = nil
			assert.Nil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Device = &corev1.ClusterConfig_Spec_Device{
				Human: &corev1.ClusterConfig_Spec_Device_Human{
					MaxPerUser:   ccMaxDevicesPerUser,
					DefaultState: corev1.Device_Spec_ACTIVE,
				},
				Workload: &corev1.ClusterConfig_Spec_Device_Workload{
					MaxPerUser:   1,
					DefaultState: corev1.Device_Spec_PENDING,
				},
			}
			assert.Nil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Device = &corev1.ClusterConfig_Spec_Device{
				Human: &corev1.ClusterConfig_Spec_Device_Human{
					MaxPerUser: ccMaxDevicesPerUser + 1,
				},
			}
			assert.NotNil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Device = &corev1.ClusterConfig_Spec_Device{
				Workload: &corev1.ClusterConfig_Spec_Device_Workload{
					MaxPerUser: ccMaxDevicesPerUser + 1,
				},
			}
			assert.NotNil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Device = &corev1.ClusterConfig_Spec_Device{
				Human: &corev1.ClusterConfig_Spec_Device_Human{
					DefaultState: corev1.Device_Spec_REJECTED,
				},
			}
			assert.NotNil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Device = &corev1.ClusterConfig_Spec_Device{
				Workload: &corev1.ClusterConfig_Spec_Device_Workload{
					DefaultState: corev1.Device_Spec_State(1000),
				},
			}
			assert.NotNil(t, srv.validateClusterConfig(ctx, cc))
		}
	})

	t.Run("ingress", func(t *testing.T) {
		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Ingress = nil
			assert.Nil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Ingress = &corev1.ClusterConfig_Spec_Ingress{
				UseForwardedForHeader: true,
				XffNumTrustedHops:     ccMaxXFFNumTrustedHops,
			}
			assert.Nil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Ingress = &corev1.ClusterConfig_Spec_Ingress{
				XffNumTrustedHops: -1,
			}
			assert.NotNil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Ingress = &corev1.ClusterConfig_Spec_Ingress{
				XffNumTrustedHops: ccMaxXFFNumTrustedHops + 1,
			}
			assert.NotNil(t, srv.validateClusterConfig(ctx, cc))
		}
	})

	t.Run("gateway", func(t *testing.T) {
		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Gateway = nil
			assert.Nil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Gateway = &corev1.ClusterConfig_Spec_Gateway{
				WireguardKeyRotationDuration: &metav1.Duration{
					Type: &metav1.Duration_Hours{Hours: 12},
				},
			}
			assert.Nil(t, srv.validateClusterConfig(ctx, cc))
		}

	})

	t.Run("dns", func(t *testing.T) {
		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Dns = nil
			assert.Nil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Dns = &corev1.ClusterConfig_Spec_DNS{}
			assert.Nil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Dns = &corev1.ClusterConfig_Spec_DNS{
				FallbackZone: &corev1.ClusterConfig_Spec_DNS_Zone{
					Servers: []string{"1.1.1.1", "2606:4700:4700::1111", "dns.example.com"},
					CacheDuration: &metav1.Duration{
						Type: &metav1.Duration_Minutes{Minutes: 10},
					},
				},
			}
			assert.Nil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			var servers []string
			for i := 0; i < ccMaxDNSServers+1; i++ {
				servers = append(servers, fmt.Sprintf("dns-%d.example.com", i))
			}
			cc.Spec.Dns = &corev1.ClusterConfig_Spec_DNS{
				FallbackZone: &corev1.ClusterConfig_Spec_DNS_Zone{
					Servers: servers,
				},
			}
			assert.NotNil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Dns = &corev1.ClusterConfig_Spec_DNS{
				FallbackZone: &corev1.ClusterConfig_Spec_DNS_Zone{
					Servers: []string{""},
				},
			}
			assert.NotNil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Dns = &corev1.ClusterConfig_Spec_DNS{
				FallbackZone: &corev1.ClusterConfig_Spec_DNS_Zone{
					Servers: []string{strings.Repeat("a", ccMaxDNSServerLen+1)},
				},
			}
			assert.NotNil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Dns = &corev1.ClusterConfig_Spec_DNS{
				FallbackZone: &corev1.ClusterConfig_Spec_DNS_Zone{
					Servers: []string{"invalid dns server"},
				},
			}
			assert.NotNil(t, srv.validateClusterConfig(ctx, cc))
		}
		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Dns = &corev1.ClusterConfig_Spec_DNS{
				FallbackZone: &corev1.ClusterConfig_Spec_DNS_Zone{
					Servers: []string{"tls://1.1.1.1:853"},
				},
				Zones: []*corev1.ClusterConfig_Spec_DNS_Zone{
					{
						Domains: []string{"example.com", "example.net."},
						Servers: []string{"udp://10.0.0.1:5353"},
						CacheDuration: &metav1.Duration{
							Type: &metav1.Duration_Minutes{Minutes: 5},
						},
					},
					{
						Domains: []string{"sub.example.com"},
						Servers: []string{"dns.internal.example"},
					},
				},
			}
			assert.Nil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Dns = &corev1.ClusterConfig_Spec_DNS{
				Zones: []*corev1.ClusterConfig_Spec_DNS_Zone{nil},
			}
			assert.NotNil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Dns = &corev1.ClusterConfig_Spec_DNS{
				Zones: []*corev1.ClusterConfig_Spec_DNS_Zone{
					{Servers: []string{"10.0.0.1"}},
				},
			}
			assert.NotNil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Dns = &corev1.ClusterConfig_Spec_DNS{
				Zones: []*corev1.ClusterConfig_Spec_DNS_Zone{
					{Domains: []string{"example.com"}},
				},
			}
			assert.NotNil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Dns = &corev1.ClusterConfig_Spec_DNS{
				Zones: []*corev1.ClusterConfig_Spec_DNS_Zone{
					{
						Domains: []string{".example.com"},
						Servers: []string{"10.0.0.1"},
					},
				},
			}
			assert.NotNil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Dns = &corev1.ClusterConfig_Spec_DNS{
				Zones: []*corev1.ClusterConfig_Spec_DNS_Zone{
					{
						Domains: []string{"example.com"},
						Servers: []string{"10.0.0.1"},
					},
					{
						Domains: []string{"EXAMPLE.COM."},
						Servers: []string{"10.0.0.2"},
					},
				},
			}
			assert.NotNil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Dns = &corev1.ClusterConfig_Spec_DNS{
				FallbackZone: &corev1.ClusterConfig_Spec_DNS_Zone{
					Domains: []string{"example.com"},
				},
			}
			assert.NotNil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			zones := make([]*corev1.ClusterConfig_Spec_DNS_Zone, 0, ccMaxDNSZones+1)
			for i := 0; i < ccMaxDNSZones+1; i++ {
				zones = append(zones, &corev1.ClusterConfig_Spec_DNS_Zone{
					Domains: []string{fmt.Sprintf("zone-%d.example.com", i)},
					Servers: []string{"10.0.0.1"},
				})
			}
			cc.Spec.Dns = &corev1.ClusterConfig_Spec_DNS{Zones: zones}
			assert.NotNil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			domains := make([]string, 0, ccMaxDNSDomainsPerZone+1)
			for i := 0; i < ccMaxDNSDomainsPerZone+1; i++ {
				domains = append(domains, fmt.Sprintf("zone-%d.example.com", i))
			}
			cc.Spec.Dns = &corev1.ClusterConfig_Spec_DNS{
				Zones: []*corev1.ClusterConfig_Spec_DNS_Zone{
					{
						Domains: domains,
						Servers: []string{"10.0.0.1"},
					},
				},
			}
			assert.NotNil(t, srv.validateClusterConfig(ctx, cc))
		}

	})
	t.Run("authorization", func(t *testing.T) {
		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Authorization = nil
			assert.Nil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Authorization = &corev1.ClusterConfig_Spec_Authorization{
				Policies: []string{policy.Metadata.Name},
				InlinePolicies: []*corev1.InlinePolicy{
					{
						Name: utilrand.GetRandomStringCanonical(8),
						Spec: &corev1.Policy_Spec{
							Rules: []*corev1.Policy_Spec_Rule{
								{
									Condition: getTestCondition(),
									Effect:    corev1.Policy_Spec_Rule_ALLOW,
								},
							},
						},
					},
				},
			}
			assert.Nil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Authorization = &corev1.ClusterConfig_Spec_Authorization{
				Policies: []string{utilrand.GetRandomStringCanonical(8)},
			}
			assert.NotNil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Authorization = &corev1.ClusterConfig_Spec_Authorization{
				InlinePolicies: []*corev1.InlinePolicy{
					{
						Name: utilrand.GetRandomStringCanonical(8),
						Spec: &corev1.Policy_Spec{
							Rules: []*corev1.Policy_Spec_Rule{
								{
									Condition: &corev1.Condition{
										Type: &corev1.Condition_Match{
											Match: "!!!!",
										},
									},
									Effect: corev1.Policy_Spec_Rule_ALLOW,
								},
							},
						},
					},
				},
			}
			assert.NotNil(t, srv.validateClusterConfig(ctx, cc))
		}
	})

	t.Run("authenticator", func(t *testing.T) {
		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Authenticator = nil
			assert.Nil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Authenticator = &corev1.ClusterConfig_Spec_Authenticator{}
			assert.Nil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Authenticator = &corev1.ClusterConfig_Spec_Authenticator{
				EnablePasskeyLogin: true,
				DefaultState:       corev1.Authenticator_Spec_PENDING,
				Fido: &corev1.ClusterConfig_Spec_Authenticator_FIDO{
					AttestationConveyancePreference: corev1.ClusterConfig_Spec_Authenticator_FIDO_ENTERPRISE,
				},
				AuthenticationEnforcementRules: []*corev1.ClusterConfig_Spec_Authenticator_EnforcementRule{
					{
						Condition: getTestCondition(),
						Effect:    corev1.ClusterConfig_Spec_Authenticator_EnforcementRule_IGNORE,
					},
				},
				RegistrationEnforcementRules: []*corev1.ClusterConfig_Spec_Authenticator_EnforcementRule{
					{
						Condition: getTestCondition(),
						Effect:    corev1.ClusterConfig_Spec_Authenticator_EnforcementRule_ENFORCE,
					},
				},
				PostAuthenticationRules: []*corev1.ClusterConfig_Spec_Authenticator_Rule{
					{
						Name:      utilrand.GetRandomStringCanonical(8),
						Condition: getTestCondition(),
						Effect:    corev1.ClusterConfig_Spec_Authenticator_Rule_DENY,
					},
				},
			}
			assert.Nil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			var rules []*corev1.ClusterConfig_Spec_Authenticator_EnforcementRule
			for i := 0; i < ccMaxRules+1; i++ {
				rules = append(rules, &corev1.ClusterConfig_Spec_Authenticator_EnforcementRule{
					Condition: getTestCondition(),
					Effect:    corev1.ClusterConfig_Spec_Authenticator_EnforcementRule_ENFORCE,
				})
			}
			cc.Spec.Authenticator = &corev1.ClusterConfig_Spec_Authenticator{
				AuthenticationEnforcementRules: rules,
			}
			assert.NotNil(t, srv.validateClusterConfig(ctx, cc))

			cc.Spec.Authenticator = &corev1.ClusterConfig_Spec_Authenticator{
				RegistrationEnforcementRules: rules,
			}
			assert.NotNil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			var rules []*corev1.ClusterConfig_Spec_Authenticator_Rule
			for i := 0; i < ccMaxRules+1; i++ {
				rules = append(rules, &corev1.ClusterConfig_Spec_Authenticator_Rule{
					Condition: getTestCondition(),
					Effect:    corev1.ClusterConfig_Spec_Authenticator_Rule_ALLOW,
				})
			}
			cc.Spec.Authenticator = &corev1.ClusterConfig_Spec_Authenticator{
				PostAuthenticationRules: rules,
			}
			assert.NotNil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Authenticator = &corev1.ClusterConfig_Spec_Authenticator{
				AuthenticationEnforcementRules: []*corev1.ClusterConfig_Spec_Authenticator_EnforcementRule{
					{
						Effect: corev1.ClusterConfig_Spec_Authenticator_EnforcementRule_ENFORCE,
					},
				},
			}
			assert.NotNil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Authenticator = &corev1.ClusterConfig_Spec_Authenticator{
				RegistrationEnforcementRules: []*corev1.ClusterConfig_Spec_Authenticator_EnforcementRule{
					{
						Condition: getTestCondition(),
						Effect:    corev1.ClusterConfig_Spec_Authenticator_EnforcementRule_EFFECT_UNKNOWN,
					},
				},
			}
			assert.NotNil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Authenticator = &corev1.ClusterConfig_Spec_Authenticator{
				AuthenticationEnforcementRules: []*corev1.ClusterConfig_Spec_Authenticator_EnforcementRule{
					{
						Condition: &corev1.Condition{
							Type: &corev1.Condition_Match{
								Match: "!!!!",
							},
						},
						Effect: corev1.ClusterConfig_Spec_Authenticator_EnforcementRule_ENFORCE,
					},
				},
			}
			assert.NotNil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Authenticator = &corev1.ClusterConfig_Spec_Authenticator{
				PostAuthenticationRules: []*corev1.ClusterConfig_Spec_Authenticator_Rule{
					{
						Condition: getTestCondition(),
						Effect:    corev1.ClusterConfig_Spec_Authenticator_Rule_EFFECT_UNKNOWN,
					},
				},
			}
			assert.NotNil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Authenticator = &corev1.ClusterConfig_Spec_Authenticator{
				PostAuthenticationRules: []*corev1.ClusterConfig_Spec_Authenticator_Rule{
					{
						Effect: corev1.ClusterConfig_Spec_Authenticator_Rule_ALLOW,
					},
				},
			}
			assert.NotNil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Authenticator = &corev1.ClusterConfig_Spec_Authenticator{
				PostAuthenticationRules: []*corev1.ClusterConfig_Spec_Authenticator_Rule{
					{
						Name:      strings.Repeat("a", ccMaxRuleNameLen+1),
						Condition: getTestCondition(),
						Effect:    corev1.ClusterConfig_Spec_Authenticator_Rule_ALLOW,
					},
				},
			}
			assert.NotNil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Authenticator = &corev1.ClusterConfig_Spec_Authenticator{
				DefaultState: corev1.Authenticator_Spec_REJECTED,
			}
			assert.NotNil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Authenticator = &corev1.ClusterConfig_Spec_Authenticator{
				Fido: &corev1.ClusterConfig_Spec_Authenticator_FIDO{
					AttestationConveyancePreference: corev1.ClusterConfig_Spec_Authenticator_FIDO_AttestationConveyancePreference(1000),
				},
			}
			assert.NotNil(t, srv.validateClusterConfig(ctx, cc))
		}
	})

	t.Run("authentication", func(t *testing.T) {
		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Authentication = nil
			assert.Nil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Authentication = &corev1.ClusterConfig_Spec_Authentication{}
			assert.Nil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Authentication = &corev1.ClusterConfig_Spec_Authentication{
				Geolocation: &corev1.ClusterConfig_Spec_Authentication_Geolocation{},
			}
			assert.NotNil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Authentication = &corev1.ClusterConfig_Spec_Authentication{
				Geolocation: &corev1.ClusterConfig_Spec_Authentication_Geolocation{
					Type: &corev1.ClusterConfig_Spec_Authentication_Geolocation_Mmdb{
						Mmdb: &corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB{},
					},
				},
			}
			assert.NotNil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Authentication = getTestAuthenticationFromConfig(utilrand.GetRandomStringCanonical(8))
			assert.NotNil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Authentication = getTestAuthenticationFromConfig("invalid config name")
			assert.NotNil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Authentication = getTestAuthenticationFromConfig(strings.Repeat("a", ccMaxNameLen+1))
			assert.NotNil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Authentication = getTestAuthenticationUpstream("https://example.com/db.mmdb", nil)
			assert.Nil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Authentication = getTestAuthenticationUpstream("", nil)
			assert.NotNil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Authentication = getTestAuthenticationUpstream(
				"https://example.com/"+strings.Repeat("a", ccMaxURLLen), nil)
			assert.NotNil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Authentication = getTestAuthenticationUpstream("not a valid url", nil)
			assert.NotNil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Authentication = getTestAuthenticationUpstream("ftp://example.com/db.mmdb", nil)
			assert.NotNil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Authentication = getTestAuthenticationUpstream("https://example.com/db.mmdb",
				&corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth{})
			assert.NotNil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Authentication = getTestAuthenticationUpstream("https://example.com/db.mmdb",
				&corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth{
					Type: &corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth_Bearer_{
						Bearer: &corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth_Bearer{
							Type: &corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth_Bearer_FromSecret{
								FromSecret: secret.Metadata.Name,
							},
						},
					},
				})
			assert.Nil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Authentication = getTestAuthenticationUpstream("https://example.com/db.mmdb",
				&corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth{
					Type: &corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth_Bearer_{
						Bearer: &corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth_Bearer{},
					},
				})
			assert.NotNil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Authentication = getTestAuthenticationUpstream("https://example.com/db.mmdb",
				&corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth{
					Type: &corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth_Bearer_{
						Bearer: &corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth_Bearer{
							Type: &corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth_Bearer_FromSecret{
								FromSecret: utilrand.GetRandomStringCanonical(8),
							},
						},
					},
				})
			assert.NotNil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Authentication = getTestAuthenticationUpstream("https://example.com/db.mmdb",
				&corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth{
					Type: &corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth_Basic_{
						Basic: &corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth_Basic{
							Username: utilrand.GetRandomStringCanonical(8),
							Password: &corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth_Basic_Password{
								Type: &corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth_Basic_Password_FromSecret{
									FromSecret: secret.Metadata.Name,
								},
							},
						},
					},
				})
			assert.Nil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Authentication = getTestAuthenticationUpstream("https://example.com/db.mmdb",
				&corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth{
					Type: &corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth_Basic_{
						Basic: &corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth_Basic{
							Password: &corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth_Basic_Password{
								Type: &corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth_Basic_Password_FromSecret{
									FromSecret: secret.Metadata.Name,
								},
							},
						},
					},
				})
			assert.NotNil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Authentication = getTestAuthenticationUpstream("https://example.com/db.mmdb",
				&corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth{
					Type: &corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth_Basic_{
						Basic: &corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth_Basic{
							Username: strings.Repeat("a", ccMaxNameLen+1),
							Password: &corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth_Basic_Password{
								Type: &corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth_Basic_Password_FromSecret{
									FromSecret: secret.Metadata.Name,
								},
							},
						},
					},
				})
			assert.NotNil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Authentication = getTestAuthenticationUpstream("https://example.com/db.mmdb",
				&corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth{
					Type: &corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth_Basic_{
						Basic: &corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth_Basic{
							Username: utilrand.GetRandomStringCanonical(8),
						},
					},
				})
			assert.NotNil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Authentication = getTestAuthenticationUpstream("https://example.com/db.mmdb",
				&corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth{
					Type: &corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth_Basic_{
						Basic: &corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth_Basic{
							Username: utilrand.GetRandomStringCanonical(8),
							Password: &corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth_Basic_Password{},
						},
					},
				})
			assert.NotNil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Authentication = getTestAuthenticationUpstream("https://example.com/db.mmdb",
				&corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth{
					Type: &corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth_Custom_{
						Custom: &corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth_Custom{
							Header: "X-Custom-Auth",
							Value: &corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth_Custom_Value{
								Type: &corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth_Custom_Value_FromSecret{
									FromSecret: secret.Metadata.Name,
								},
							},
						},
					},
				})
			assert.Nil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Authentication = getTestAuthenticationUpstream("https://example.com/db.mmdb",
				&corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth{
					Type: &corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth_Custom_{
						Custom: &corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth_Custom{
							Value: &corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth_Custom_Value{
								Type: &corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth_Custom_Value_FromSecret{
									FromSecret: secret.Metadata.Name,
								},
							},
						},
					},
				})
			assert.NotNil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Authentication = getTestAuthenticationUpstream("https://example.com/db.mmdb",
				&corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth{
					Type: &corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth_Custom_{
						Custom: &corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth_Custom{
							Header: strings.Repeat("a", ccMaxNameLen+1),
							Value: &corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth_Custom_Value{
								Type: &corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth_Custom_Value_FromSecret{
									FromSecret: secret.Metadata.Name,
								},
							},
						},
					},
				})
			assert.NotNil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Authentication = getTestAuthenticationUpstream("https://example.com/db.mmdb",
				&corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth{
					Type: &corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth_Custom_{
						Custom: &corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth_Custom{
							Header: "X-Custom-Auth",
						},
					},
				})
			assert.NotNil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Authentication = getTestAuthenticationUpstream("https://example.com/db.mmdb",
				&corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth{
					Type: &corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth_Query_{
						Query: &corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth_Query{
							Key: "license_key",
							Value: &corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth_Query_Value{
								Type: &corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth_Query_Value_FromSecret{
									FromSecret: secret.Metadata.Name,
								},
							},
						},
					},
				})
			assert.Nil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Authentication = getTestAuthenticationUpstream("https://example.com/db.mmdb",
				&corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth{
					Type: &corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth_Query_{
						Query: &corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth_Query{
							Value: &corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth_Query_Value{
								Type: &corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth_Query_Value_FromSecret{
									FromSecret: secret.Metadata.Name,
								},
							},
						},
					},
				})
			assert.NotNil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Authentication = getTestAuthenticationUpstream("https://example.com/db.mmdb",
				&corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth{
					Type: &corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth_Query_{
						Query: &corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth_Query{
							Key: strings.Repeat("a", ccMaxNameLen+1),
							Value: &corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth_Query_Value{
								Type: &corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth_Query_Value_FromSecret{
									FromSecret: secret.Metadata.Name,
								},
							},
						},
					},
				})
			assert.NotNil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Authentication = getTestAuthenticationUpstream("https://example.com/db.mmdb",
				&corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth{
					Type: &corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth_Query_{
						Query: &corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth_Query{
							Key: "license_key",
						},
					},
				})
			assert.NotNil(t, srv.validateClusterConfig(ctx, cc))
		}
	})

	t.Run("login-default-service", func(t *testing.T) {
		svc := tests.GenService("default")
		svc.Spec.Mode = corev1.Service_Spec_WEB
		svc.Spec.IsPublic = true
		_, err := srv.CreateService(ctx, svc)
		assert.Nil(t, err)

		private := tests.GenService("default")
		private.Spec.Mode = corev1.Service_Spec_WEB
		_, err = srv.CreateService(ctx, private)
		assert.Nil(t, err)

		auth := tests.GenService("default")
		auth.Metadata.Name = "default.default"
		auth.Spec.Mode = corev1.Service_Spec_WEB
		auth.Spec.IsPublic = true
		_, err = srv.DoCreateService(ctx, auth, true)
		assert.Nil(t, err)

		rdp := tests.GenService("default")
		rdp.Spec.Mode = corev1.Service_Spec_RDP_WEB
		rdp.Spec.IsPublic = true
		rdp.Spec.Config.Upstream.Type = &corev1.Service_Spec_Config_Upstream_Url{Url: "rdp://localhost"}
		_, err = srv.CreateService(ctx, rdp)
		assert.Nil(t, err)

		for _, tc := range []struct {
			name  string
			valid bool
		}{
			{name: ""},
			{name: svc.Metadata.Name, valid: true},
			{name: strings.TrimSuffix(svc.Metadata.Name, ".default"), valid: true},
			{name: rdp.Metadata.Name, valid: true},
			{name: private.Metadata.Name},
			{name: "api.octelium"},
			{name: "default"},
			{name: "default.default"},
			{name: "missing.default"},
			{name: "https://outside.test"},
			{name: "app.default/path"},
			{name: "app.default.example.com"},
		} {
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Authentication = &corev1.ClusterConfig_Spec_Authentication{
				Login: &corev1.ClusterConfig_Spec_Authentication_Login{
					DefaultServiceRules: []*corev1.ClusterConfig_Spec_Authentication_Login_DefaultServiceRule{
						{
							Condition: getTestCondition(),
							Name:      tc.name,
						},
					},
				},
			}
			err := srv.validateClusterConfig(ctx, cc)
			assert.Equal(t, tc.valid, err == nil, "%s: %+v", tc.name, err)
		}

		getRule := func(condition *corev1.Condition) *corev1.ClusterConfig_Spec_Authentication_Login_DefaultServiceRule {
			return &corev1.ClusterConfig_Spec_Authentication_Login_DefaultServiceRule{
				Condition: condition,
				Name:      svc.Metadata.Name,
			}
		}

		for _, tc := range []struct {
			name  string
			rules []*corev1.ClusterConfig_Spec_Authentication_Login_DefaultServiceRule
			valid bool
		}{
			{name: "no rules", valid: true},
			{name: "match", valid: true,
				rules: []*corev1.ClusterConfig_Spec_Authentication_Login_DefaultServiceRule{
					getRule(&corev1.Condition{Type: &corev1.Condition_Match{Match: `"ops" in ctx.user.spec.groups`}}),
					getRule(getTestCondition()),
				}},
			{name: "nil rule",
				rules: []*corev1.ClusterConfig_Spec_Authentication_Login_DefaultServiceRule{nil}},
			{name: "no condition",
				rules: []*corev1.ClusterConfig_Spec_Authentication_Login_DefaultServiceRule{getRule(nil)}},
			{name: "empty condition",
				rules: []*corev1.ClusterConfig_Spec_Authentication_Login_DefaultServiceRule{
					getRule(&corev1.Condition{})}},
			{name: "invalid condition",
				rules: []*corev1.ClusterConfig_Spec_Authentication_Login_DefaultServiceRule{
					getRule(&corev1.Condition{Type: &corev1.Condition_Match{Match: `ctx.user ==`}})}},
			{name: "invalid later rule",
				rules: []*corev1.ClusterConfig_Spec_Authentication_Login_DefaultServiceRule{
					getRule(getTestCondition()),
					{Condition: getTestCondition(), Name: "missing.default"},
				}},
			{name: "too many rules",
				rules: slices.Repeat(
					[]*corev1.ClusterConfig_Spec_Authentication_Login_DefaultServiceRule{getRule(getTestCondition())},
					ccMaxRules+1)},
		} {
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Authentication = &corev1.ClusterConfig_Spec_Authentication{
				Login: &corev1.ClusterConfig_Spec_Authentication_Login{DefaultServiceRules: tc.rules},
			}
			err := srv.validateClusterConfig(ctx, cc)
			assert.Equal(t, tc.valid, err == nil, "%s: %+v", tc.name, err)
		}
	})

	t.Run("login", func(t *testing.T) {
		svg := `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><circle cx="5" cy="5" r="4"/></svg>`
		pngIcon := getTestLoginIconPNG(t)

		createConfig := func(data *corev1.Config_Data) string {
			cfg, err := srv.CreateConfig(ctx, genTestConfig(data))
			assert.Nil(t, err, "%+v", err)
			return cfg.Metadata.Name
		}

		svgConfig := createConfig(&corev1.Config_Data{
			Type: &corev1.Config_Data_Value{
				Value: svg,
			},
		})
		pngConfig := createConfig(&corev1.Config_Data{
			Type: &corev1.Config_Data_ValueBytes{
				ValueBytes: pngIcon,
			},
		})
		largeConfig := createConfig(&corev1.Config_Data{
			Type: &corev1.Config_Data_ValueBytes{
				ValueBytes: append(pngIcon, make([]byte, loginicon.MaxInlineSize)...),
			},
		})
		tooLargeConfig := createConfig(&corev1.Config_Data{
			Type: &corev1.Config_Data_ValueBytes{
				ValueBytes: append(pngIcon, make([]byte, loginicon.MaxSize)...),
			},
		})
		textConfig := createConfig(&corev1.Config_Data{
			Type: &corev1.Config_Data_Value{
				Value: "hello world",
			},
		})
		dataMapConfig := createConfig(&corev1.Config_Data{
			Type: &corev1.Config_Data_DataMap_{
				DataMap: &corev1.Config_Data_DataMap{
					Map: map[string][]byte{
						"icon": pngIcon,
					},
				},
			},
		})

		for _, tc := range []struct {
			login *corev1.ClusterConfig_Spec_Authentication_Login
			valid bool
		}{
			{login: nil, valid: true},
			{login: &corev1.ClusterConfig_Spec_Authentication_Login{}, valid: true},
			{login: getTestLogin(&corev1.ClusterConfig_Spec_Authentication_Login_Icon{}), valid: false},
			{login: getTestLogin(getTestLoginIconInline(svg)), valid: true},
			{login: getTestLogin(getTestLoginIconInline("\n" + svg + "\n")), valid: true},
			{login: getTestLogin(getTestLoginIconInline("")), valid: false},
			{login: getTestLogin(getTestLoginIconInline("hello world")), valid: false},
			{login: getTestLogin(getTestLoginIconInline("<html><svg/></html>")), valid: false},
			{login: getTestLogin(getTestLoginIconInline(
				svg[:len(svg)-len("</svg>")] + strings.Repeat(" ", loginicon.MaxInlineSize) + "</svg>")), valid: false},
			{login: getTestLogin(getTestLoginIconInlineBytes(pngIcon)), valid: true},
			{login: getTestLogin(getTestLoginIconInlineBytes([]byte(svg))), valid: true},
			{login: getTestLogin(getTestLoginIconInlineBytes(nil)), valid: false},
			{login: getTestLogin(getTestLoginIconInlineBytes([]byte("GIF89a"))), valid: false},
			{login: getTestLogin(getTestLoginIconInlineBytes(
				append(pngIcon, make([]byte, loginicon.MaxInlineSize-len(pngIcon))...))), valid: true},
			{login: getTestLogin(getTestLoginIconInlineBytes(
				append(pngIcon, make([]byte, loginicon.MaxInlineSize-len(pngIcon)+1)...))), valid: false},
			{login: getTestLogin(getTestLoginIconFromConfig(svgConfig)), valid: true},
			{login: getTestLogin(getTestLoginIconFromConfig(pngConfig)), valid: true},
			{login: getTestLogin(getTestLoginIconFromConfig(largeConfig)), valid: true},
			{login: getTestLogin(getTestLoginIconFromConfig(tooLargeConfig)), valid: false},
			{login: getTestLogin(getTestLoginIconFromConfig(textConfig)), valid: false},
			{login: getTestLogin(getTestLoginIconFromConfig(dataMapConfig)), valid: false},
			{login: getTestLogin(getTestLoginIconFromConfig(genTestConfigName())), valid: false},
			{login: getTestLogin(getTestLoginIconFromConfig("")), valid: false},
			{login: getTestLogin(getTestLoginIconFromConfig("invalid config name")), valid: false},
		} {
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Authentication = &corev1.ClusterConfig_Spec_Authentication{
				Login: tc.login,
			}

			if tc.valid {
				assert.Nil(t, srv.validateClusterConfig(ctx, cc))
			} else {
				assert.NotNil(t, srv.validateClusterConfig(ctx, cc))
			}
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Authentication = getTestAuthenticationUpstream("https://example.com/db.mmdb", nil)
			cc.Spec.Authentication.Login = getTestLogin(getTestLoginIconInline(svg))
			assert.Nil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Authentication = getTestAuthenticationUpstream("ftp://example.com/db.mmdb", nil)
			cc.Spec.Authentication.Login = getTestLogin(getTestLoginIconInline(svg))
			assert.NotNil(t, srv.validateClusterConfig(ctx, cc))
		}

		{
			cc := getTestClusterConfig(ctx, t, srv)
			cc.Spec.Authentication = getTestAuthenticationUpstream("https://example.com/db.mmdb", nil)
			cc.Spec.Authentication.Login = getTestLogin(getTestLoginIconInline("hello world"))
			assert.NotNil(t, srv.validateClusterConfig(ctx, cc))
		}
	})
}

func getTestLoginIconPNG(t *testing.T) []byte {
	var buf bytes.Buffer
	assert.Nil(t, png.Encode(&buf, image.NewRGBA(image.Rect(0, 0, 4, 4))))
	return buf.Bytes()
}

func getTestLogin(icon *corev1.ClusterConfig_Spec_Authentication_Login_Icon) *corev1.ClusterConfig_Spec_Authentication_Login {
	return &corev1.ClusterConfig_Spec_Authentication_Login{
		Icon: icon,
	}
}

func getTestLoginIconInline(arg string) *corev1.ClusterConfig_Spec_Authentication_Login_Icon {
	return &corev1.ClusterConfig_Spec_Authentication_Login_Icon{
		Type: &corev1.ClusterConfig_Spec_Authentication_Login_Icon_Inline{
			Inline: arg,
		},
	}
}

func getTestLoginIconInlineBytes(arg []byte) *corev1.ClusterConfig_Spec_Authentication_Login_Icon {
	return &corev1.ClusterConfig_Spec_Authentication_Login_Icon{
		Type: &corev1.ClusterConfig_Spec_Authentication_Login_Icon_InlineBytes{
			InlineBytes: arg,
		},
	}
}

func getTestLoginIconFromConfig(name string) *corev1.ClusterConfig_Spec_Authentication_Login_Icon {
	return &corev1.ClusterConfig_Spec_Authentication_Login_Icon{
		Type: &corev1.ClusterConfig_Spec_Authentication_Login_Icon_FromConfig{
			FromConfig: name,
		},
	}
}

func getTestAuthenticationFromConfig(name string) *corev1.ClusterConfig_Spec_Authentication {
	return &corev1.ClusterConfig_Spec_Authentication{
		Geolocation: &corev1.ClusterConfig_Spec_Authentication_Geolocation{
			Type: &corev1.ClusterConfig_Spec_Authentication_Geolocation_Mmdb{
				Mmdb: &corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB{
					Type: &corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_FromConfig{
						FromConfig: name,
					},
				},
			},
		},
	}
}

func getTestAuthenticationUpstream(url string,
	auth *corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_Auth) *corev1.ClusterConfig_Spec_Authentication {
	return &corev1.ClusterConfig_Spec_Authentication{
		Geolocation: &corev1.ClusterConfig_Spec_Authentication_Geolocation{
			Type: &corev1.ClusterConfig_Spec_Authentication_Geolocation_Mmdb{
				Mmdb: &corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB{
					Type: &corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream_{
						Upstream: &corev1.ClusterConfig_Spec_Authentication_Geolocation_MMDB_Upstream{
							Url:  url,
							Auth: auth,
						},
					},
				},
			},
		},
	}
}

func TestValidateCCAuthenticatorTPM(t *testing.T) {

	rootCA, err := utils_cert.GenerateCARoot()
	assert.Nil(t, err, "%+v", err)

	rootCAPEM, err := rootCA.GetCertPEM()
	assert.Nil(t, err, "%+v", err)

	interCA, err := utils_cert.GenerateIntermediateCATmp("Test Intermediate CA", rootCA)
	assert.Nil(t, err, "%+v", err)

	interCAPEM, err := interCA.GetCertPEM()
	assert.Nil(t, err, "%+v", err)

	leaf, err := utils_cert.GenerateCertificateTmp("Test Leaf", rootCA, false)
	assert.Nil(t, err, "%+v", err)

	leafPEM, err := leaf.GetCertPEM()
	assert.Nil(t, err, "%+v", err)

	getTPM := func(trust *corev1.ClusterConfig_Spec_Authenticator_TPM_EndorsementTrust) *corev1.ClusterConfig_Spec_Authenticator_TPM {
		return &corev1.ClusterConfig_Spec_Authenticator_TPM{
			EndorsementTrust: trust,
		}
	}

	assert.Nil(t, validateCCAuthenticatorTPM(nil))
	assert.Nil(t, validateCCAuthenticatorTPM(getTPM(nil)))

	assert.Nil(t, validateCCAuthenticatorTPM(getTPM(
		&corev1.ClusterConfig_Spec_Authenticator_TPM_EndorsementTrust{
			Mode: corev1.ClusterConfig_Spec_Authenticator_TPM_EndorsementTrust_DISABLED,
		})))

	assert.Nil(t, validateCCAuthenticatorTPM(getTPM(
		&corev1.ClusterConfig_Spec_Authenticator_TPM_EndorsementTrust{
			Mode:            corev1.ClusterConfig_Spec_Authenticator_TPM_EndorsementTrust_REQUIRE_VERIFIED,
			TrustedCAs:      []string{rootCAPEM},
			IntermediateCAs: []string{interCAPEM},
		})))

	for _, mode := range []corev1.ClusterConfig_Spec_Authenticator_TPM_EndorsementTrust_Mode{
		corev1.ClusterConfig_Spec_Authenticator_TPM_EndorsementTrust_VERIFY_IF_PRESENT,
		corev1.ClusterConfig_Spec_Authenticator_TPM_EndorsementTrust_REQUIRE_VERIFIED,
	} {
		assert.NotNil(t, validateCCAuthenticatorTPM(getTPM(
			&corev1.ClusterConfig_Spec_Authenticator_TPM_EndorsementTrust{
				Mode: mode,
			})))

		assert.NotNil(t, validateCCAuthenticatorTPM(getTPM(
			&corev1.ClusterConfig_Spec_Authenticator_TPM_EndorsementTrust{
				Mode:            mode,
				IntermediateCAs: []string{interCAPEM},
			})))
	}

	assert.NotNil(t, validateCCAuthenticatorTPM(getTPM(
		&corev1.ClusterConfig_Spec_Authenticator_TPM_EndorsementTrust{
			Mode: corev1.ClusterConfig_Spec_Authenticator_TPM_EndorsementTrust_Mode(100),
		})))

	assert.NotNil(t, validateCCAuthenticatorTPM(getTPM(
		&corev1.ClusterConfig_Spec_Authenticator_TPM_EndorsementTrust{
			Mode:       corev1.ClusterConfig_Spec_Authenticator_TPM_EndorsementTrust_REQUIRE_VERIFIED,
			TrustedCAs: []string{leafPEM},
		})))

	assert.NotNil(t, validateCCAuthenticatorTPM(getTPM(
		&corev1.ClusterConfig_Spec_Authenticator_TPM_EndorsementTrust{
			Mode:            corev1.ClusterConfig_Spec_Authenticator_TPM_EndorsementTrust_REQUIRE_VERIFIED,
			TrustedCAs:      []string{rootCAPEM},
			IntermediateCAs: []string{leafPEM},
		})))

	assert.NotNil(t, validateCCAuthenticatorTPM(getTPM(
		&corev1.ClusterConfig_Spec_Authenticator_TPM_EndorsementTrust{
			Mode:       corev1.ClusterConfig_Spec_Authenticator_TPM_EndorsementTrust_REQUIRE_VERIFIED,
			TrustedCAs: []string{"not a PEM certificate"},
		})))

	assert.NotNil(t, validateCCAuthenticatorTPM(getTPM(
		&corev1.ClusterConfig_Spec_Authenticator_TPM_EndorsementTrust{
			Mode:       corev1.ClusterConfig_Spec_Authenticator_TPM_EndorsementTrust_REQUIRE_VERIFIED,
			TrustedCAs: []string{strings.Repeat("A", ccMaxTPMCALen+1)},
		})))

	{
		var trustedCAs []string
		for i := 0; i < ccMaxTPMCAs+1; i++ {
			trustedCAs = append(trustedCAs, rootCAPEM)
		}

		assert.NotNil(t, validateCCAuthenticatorTPM(getTPM(
			&corev1.ClusterConfig_Spec_Authenticator_TPM_EndorsementTrust{
				Mode:       corev1.ClusterConfig_Spec_Authenticator_TPM_EndorsementTrust_REQUIRE_VERIFIED,
				TrustedCAs: trustedCAs,
			})))
	}
}

func TestValidateCCAuthenticatorFIDO(t *testing.T) {

	assert.Nil(t, validateCCAuthenticatorFIDO(nil))
	assert.Nil(t, validateCCAuthenticatorFIDO(&corev1.ClusterConfig_Spec_Authenticator_FIDO{}))

	for _, arg := range []corev1.ClusterConfig_Spec_Authenticator_FIDO_AttestationConveyancePreference{
		corev1.ClusterConfig_Spec_Authenticator_FIDO_ATTESTATION_CONVEYANCE_PREFERENCE_UNSET,
		corev1.ClusterConfig_Spec_Authenticator_FIDO_DIRECT,
		corev1.ClusterConfig_Spec_Authenticator_FIDO_INDIRECT,
		corev1.ClusterConfig_Spec_Authenticator_FIDO_NONE,
		corev1.ClusterConfig_Spec_Authenticator_FIDO_ENTERPRISE,
	} {
		assert.Nil(t, validateCCAuthenticatorFIDO(&corev1.ClusterConfig_Spec_Authenticator_FIDO{
			AttestationConveyancePreference: arg,
		}), "%v", arg)
	}

	for _, arg := range []corev1.ClusterConfig_Spec_Authenticator_FIDO_UserVerification{
		corev1.ClusterConfig_Spec_Authenticator_FIDO_USER_VERIFICATION_UNSET,
		corev1.ClusterConfig_Spec_Authenticator_FIDO_REQUIRED,
		corev1.ClusterConfig_Spec_Authenticator_FIDO_PREFERRED,
		corev1.ClusterConfig_Spec_Authenticator_FIDO_DISCOURAGED,
	} {
		assert.Nil(t, validateCCAuthenticatorFIDO(&corev1.ClusterConfig_Spec_Authenticator_FIDO{
			UserVerification: arg,
		}), "%v", arg)
	}

	for _, arg := range []corev1.ClusterConfig_Spec_Authenticator_FIDO_UserVerification{
		corev1.ClusterConfig_Spec_Authenticator_FIDO_UserVerification(4),
		corev1.ClusterConfig_Spec_Authenticator_FIDO_UserVerification(1000),
		corev1.ClusterConfig_Spec_Authenticator_FIDO_UserVerification(-1),
	} {
		assert.NotNil(t, validateCCAuthenticatorFIDO(&corev1.ClusterConfig_Spec_Authenticator_FIDO{
			UserVerification: arg,
		}), "%v", arg)
	}

	assert.NotNil(t, validateCCAuthenticatorFIDO(&corev1.ClusterConfig_Spec_Authenticator_FIDO{
		AttestationConveyancePreference: corev1.ClusterConfig_Spec_Authenticator_FIDO_AttestationConveyancePreference(1000),
		UserVerification:                corev1.ClusterConfig_Spec_Authenticator_FIDO_REQUIRED,
	}))
}
