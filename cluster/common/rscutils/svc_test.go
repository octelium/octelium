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

package rscutils

import (
	"testing"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/cluster/common/tests"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	"github.com/stretchr/testify/assert"
)

func TestGetMergedServiceConfig(t *testing.T) {

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})

	{
		svc := &corev1.Service{
			Spec: &corev1.Service_Spec{

				DynamicConfig: &corev1.Service_Spec_DynamicConfig{
					Configs: []*corev1.Service_Spec_Config{
						{
							Name: utilrand.GetRandomStringCanonical(7),
							Type: &corev1.Service_Spec_Config_Http{
								Http: &corev1.Service_Spec_Config_HTTP{
									Auth: &corev1.Service_Spec_Config_HTTP_Auth{
										Type: &corev1.Service_Spec_Config_HTTP_Auth_Basic_{
											Basic: &corev1.Service_Spec_Config_HTTP_Auth_Basic{
												Password: &corev1.Service_Spec_Config_HTTP_Auth_Basic_Password{
													Type: &corev1.Service_Spec_Config_HTTP_Auth_Basic_Password_FromSecret{
														FromSecret: utilrand.GetRandomStringCanonical(8),
													},
												},
											},
										},
									},
								},
							},
						},
					},
				},
			},
		}

		cfg := svc.Spec.DynamicConfig.Configs[0]
		res := GetMergedServiceConfig(cfg, svc)

		assert.True(t, pbutils.IsEqual(res, cfg))
	}

	{
		svc := &corev1.Service{
			Spec: &corev1.Service_Spec{

				DynamicConfig: &corev1.Service_Spec_DynamicConfig{
					Configs: []*corev1.Service_Spec_Config{
						{
							Name:   utilrand.GetRandomStringCanonical(7),
							Parent: "default",
							Type: &corev1.Service_Spec_Config_Http{
								Http: &corev1.Service_Spec_Config_HTTP{
									Auth: &corev1.Service_Spec_Config_HTTP_Auth{
										Type: &corev1.Service_Spec_Config_HTTP_Auth_Basic_{
											Basic: &corev1.Service_Spec_Config_HTTP_Auth_Basic{
												Password: &corev1.Service_Spec_Config_HTTP_Auth_Basic_Password{
													Type: &corev1.Service_Spec_Config_HTTP_Auth_Basic_Password_FromSecret{
														FromSecret: utilrand.GetRandomStringCanonical(8),
													},
												},
											},
										},
									},
								},
							},
						},
					},
				},
			},
		}

		cfg := svc.Spec.DynamicConfig.Configs[0]
		res := GetMergedServiceConfig(cfg, svc)

		assert.True(t, pbutils.IsEqual(res, cfg))
	}

	{
		svc := &corev1.Service{
			Spec: &corev1.Service_Spec{
				Config: &corev1.Service_Spec_Config{
					Type: &corev1.Service_Spec_Config_Http{
						Http: &corev1.Service_Spec_Config_HTTP{
							Auth: &corev1.Service_Spec_Config_HTTP_Auth{
								Type: &corev1.Service_Spec_Config_HTTP_Auth_Basic_{
									Basic: &corev1.Service_Spec_Config_HTTP_Auth_Basic{
										Username: utilrand.GetRandomStringCanonical(12),
									},
								},
							},
						},
					},
				},

				DynamicConfig: &corev1.Service_Spec_DynamicConfig{
					Configs: []*corev1.Service_Spec_Config{
						{
							Name:   utilrand.GetRandomStringCanonical(7),
							Parent: "default",
							Type: &corev1.Service_Spec_Config_Http{
								Http: &corev1.Service_Spec_Config_HTTP{
									Auth: &corev1.Service_Spec_Config_HTTP_Auth{
										Type: &corev1.Service_Spec_Config_HTTP_Auth_Basic_{
											Basic: &corev1.Service_Spec_Config_HTTP_Auth_Basic{
												Password: &corev1.Service_Spec_Config_HTTP_Auth_Basic_Password{
													Type: &corev1.Service_Spec_Config_HTTP_Auth_Basic_Password_FromSecret{
														FromSecret: utilrand.GetRandomStringCanonical(8),
													},
												},
											},
										},
									},
								},
							},
						},
					},
				},
			},
		}

		cfg := svc.Spec.DynamicConfig.Configs[0]
		res := GetMergedServiceConfig(cfg, svc)

		assert.Equal(t, svc.Spec.Config.GetHttp().GetAuth().GetBasic().Username,
			res.GetHttp().GetAuth().GetBasic().Username)

		assert.Equal(t, cfg.GetHttp().GetAuth().GetBasic().Password.GetFromSecret(),
			res.GetHttp().GetAuth().GetBasic().Password.GetFromSecret())
	}

	{
		svc := &corev1.Service{
			Spec: &corev1.Service_Spec{

				DynamicConfig: &corev1.Service_Spec_DynamicConfig{
					Configs: []*corev1.Service_Spec_Config{

						{
							Name: "root",
							Type: &corev1.Service_Spec_Config_Http{
								Http: &corev1.Service_Spec_Config_HTTP{
									Auth: &corev1.Service_Spec_Config_HTTP_Auth{
										Type: &corev1.Service_Spec_Config_HTTP_Auth_Basic_{
											Basic: &corev1.Service_Spec_Config_HTTP_Auth_Basic{
												Username: utilrand.GetRandomStringCanonical(12),
											},
										},
									},
								},
							},
						},
						{
							Name:   utilrand.GetRandomStringCanonical(7),
							Parent: "root",
							Type: &corev1.Service_Spec_Config_Http{
								Http: &corev1.Service_Spec_Config_HTTP{
									Auth: &corev1.Service_Spec_Config_HTTP_Auth{
										Type: &corev1.Service_Spec_Config_HTTP_Auth_Basic_{
											Basic: &corev1.Service_Spec_Config_HTTP_Auth_Basic{
												Password: &corev1.Service_Spec_Config_HTTP_Auth_Basic_Password{
													Type: &corev1.Service_Spec_Config_HTTP_Auth_Basic_Password_FromSecret{
														FromSecret: utilrand.GetRandomStringCanonical(8),
													},
												},
											},
										},
									},
								},
							},
						},
					},
				},
			},
		}

		cfg := svc.Spec.DynamicConfig.Configs[1]
		root := svc.Spec.DynamicConfig.Configs[0]
		res := GetMergedServiceConfig(cfg, svc)

		assert.Equal(t, root.GetHttp().GetAuth().GetBasic().Username,
			res.GetHttp().GetAuth().GetBasic().Username)

		assert.Equal(t, cfg.GetHttp().GetAuth().GetBasic().Password.GetFromSecret(),
			res.GetHttp().GetAuth().GetBasic().Password.GetFromSecret())
	}
}

func TestMergedServiceConfigIsolation(t *testing.T) {
	for _, parentName := range []string{"default", "named-parent"} {
		t.Run(parentName, func(t *testing.T) {
			parent := &corev1.Service_Spec_Config{
				Name: parentName,
				Upstream: &corev1.Service_Spec_Config_Upstream{
					Type: &corev1.Service_Spec_Config_Upstream_Url{Url: "https://parent.example.com"},
				},
				Tls: &corev1.Service_Spec_Config_TLS{TrustedCAs: []string{"parent-ca"}},
				Type: &corev1.Service_Spec_Config_Http{Http: &corev1.Service_Spec_Config_HTTP{
					Auth: &corev1.Service_Spec_Config_HTTP_Auth{Type: &corev1.Service_Spec_Config_HTTP_Auth_Basic_{
						Basic: &corev1.Service_Spec_Config_HTTP_Auth_Basic{
							Username: "parent-user",
							Password: &corev1.Service_Spec_Config_HTTP_Auth_Basic_Password{
								Type: &corev1.Service_Spec_Config_HTTP_Auth_Basic_Password_FromSecret{FromSecret: "parent-password"},
							},
						},
					}},
					Cors: &corev1.Service_Spec_Config_HTTP_CORS{AllowOriginStringMatch: []string{"https://parent.example.com"}},
				}},
			}
			child := &corev1.Service_Spec_Config{
				Name: "child", Parent: parentName,
				Upstream: &corev1.Service_Spec_Config_Upstream{
					Type: &corev1.Service_Spec_Config_Upstream_Url{Url: "https://child.example.com"},
				},
				Tls: &corev1.Service_Spec_Config_TLS{TrustedCAs: []string{"child-ca"}},
				Type: &corev1.Service_Spec_Config_Http{Http: &corev1.Service_Spec_Config_HTTP{
					Auth: &corev1.Service_Spec_Config_HTTP_Auth{Type: &corev1.Service_Spec_Config_HTTP_Auth_Basic_{
						Basic: &corev1.Service_Spec_Config_HTTP_Auth_Basic{Username: "child-user"},
					}},
					Cors: &corev1.Service_Spec_Config_HTTP_CORS{AllowOriginStringMatch: []string{"https://child.example.com"}},
				}},
			}
			svc := &corev1.Service{Spec: &corev1.Service_Spec{
				Config: parent, DynamicConfig: &corev1.Service_Spec_DynamicConfig{Configs: []*corev1.Service_Spec_Config{parent, child}},
			}}
			beforeService := pbutils.Clone(svc)
			beforeChild := pbutils.Clone(child)
			merged := GetMergedServiceConfig(child, svc)
			assert.Equal(t, "child", merged.Name)
			assert.Equal(t, "https://child.example.com", merged.Upstream.GetUrl())
			assert.Equal(t, "child-user", merged.GetHttp().Auth.GetBasic().Username)
			assert.Equal(t, "parent-password", merged.GetHttp().Auth.GetBasic().Password.GetFromSecret())
			assert.Equal(t, []string{"parent-ca", "child-ca"}, merged.Tls.TrustedCAs)
			assert.Equal(t, []string{"https://parent.example.com", "https://child.example.com"},
				merged.GetHttp().Cors.AllowOriginStringMatch)

			merged.Tls.TrustedCAs[0] = "changed-ca"
			merged.GetHttp().Cors.AllowOriginStringMatch[1] = "https://changed.example.com"
			merged.GetHttp().Auth.GetBasic().Password.Type = &corev1.Service_Spec_Config_HTTP_Auth_Basic_Password_FromSecret{FromSecret: "changed-password"}
			merged.Upstream.Type = &corev1.Service_Spec_Config_Upstream_Url{Url: "https://changed.example.com"}
			assert.True(t, pbutils.IsEqual(beforeService, svc))
			assert.True(t, pbutils.IsEqual(beforeChild, child))
			assert.Equal(t, "parent-password", GetMergedServiceConfig(child, svc).GetHttp().Auth.GetBasic().Password.GetFromSecret())
		})
	}
}

func TestMergedServiceConfigAuthenticationReplacement(t *testing.T) {
	parent := &corev1.Service_Spec_Config{
		Upstream: &corev1.Service_Spec_Config_Upstream{
			Type: &corev1.Service_Spec_Config_Upstream_Url{Url: "https://upstream.example.com"},
		},
		Type: &corev1.Service_Spec_Config_Http{Http: &corev1.Service_Spec_Config_HTTP{
			Auth: &corev1.Service_Spec_Config_HTTP_Auth{Type: &corev1.Service_Spec_Config_HTTP_Auth_Basic_{
				Basic: &corev1.Service_Spec_Config_HTTP_Auth_Basic{Username: "parent-user"},
			}},
		}},
	}
	child := &corev1.Service_Spec_Config{
		Name: "child", Parent: "default",
		Type: &corev1.Service_Spec_Config_Http{Http: &corev1.Service_Spec_Config_HTTP{
			Auth: &corev1.Service_Spec_Config_HTTP_Auth{Type: &corev1.Service_Spec_Config_HTTP_Auth_Bearer_{
				Bearer: &corev1.Service_Spec_Config_HTTP_Auth_Bearer{
					Type: &corev1.Service_Spec_Config_HTTP_Auth_Bearer_FromSecret{FromSecret: "child-token"},
				},
			}},
		}},
	}
	svc := &corev1.Service{Spec: &corev1.Service_Spec{Config: parent}}
	merged := GetMergedServiceConfig(child, svc)
	assert.Nil(t, merged.GetHttp().Auth.GetBasic())
	assert.Equal(t, "child-token", merged.GetHttp().Auth.GetBearer().GetFromSecret())
	assert.Equal(t, "https://upstream.example.com", merged.Upstream.GetUrl())
	assert.NotSame(t, parent.Upstream, merged.Upstream)
	assert.NotSame(t, child.GetHttp().Auth, merged.GetHttp().Auth)
	assert.Equal(t, "parent-user", parent.GetHttp().Auth.GetBasic().Username)
}

func TestMergedServiceConfigMissingParent(t *testing.T) {
	child := &corev1.Service_Spec_Config{
		Name: "child", Parent: "missing",
		Upstream: &corev1.Service_Spec_Config_Upstream{
			Type: &corev1.Service_Spec_Config_Upstream_Url{Url: "https://child.example.com"},
		},
	}
	svc := &corev1.Service{Spec: &corev1.Service_Spec{
		DynamicConfig: &corev1.Service_Spec_DynamicConfig{Configs: []*corev1.Service_Spec_Config{
			{Name: "other", Tls: &corev1.Service_Spec_Config_TLS{TrustedCAs: []string{"other-ca"}}},
		}},
	}}
	before := pbutils.Clone(child)
	merged := GetMergedServiceConfig(child, svc)
	assert.True(t, pbutils.IsEqual(before, merged))
	assert.Nil(t, merged.Tls)

	child.Parent = "default"
	before = pbutils.Clone(child)
	merged = GetMergedServiceConfig(child, svc)
	assert.True(t, pbutils.IsEqual(before, merged))
	assert.NotSame(t, child, merged)
}

func TestMergedServiceConfigFailover(t *testing.T) {
	{
		parent := &corev1.Service_Spec_Config{
			Upstream: &corev1.Service_Spec_Config_Upstream{
				Type: &corev1.Service_Spec_Config_Upstream_Url{Url: "https://parent.example.com"},
			},
			Type: &corev1.Service_Spec_Config_Http{Http: &corev1.Service_Spec_Config_HTTP{
				Failover: &corev1.Service_Spec_Config_HTTP_Failover{
					Configs:     []string{"child"},
					StatusCodes: []int32{429},
				},
				EnableRequestBuffering: true,
			}},
		}
		child := &corev1.Service_Spec_Config{
			Name: "child", Parent: "default",
			Upstream: &corev1.Service_Spec_Config_Upstream{
				Type: &corev1.Service_Spec_Config_Upstream_Url{Url: "https://child.example.com"},
			},
		}
		svc := &corev1.Service{Spec: &corev1.Service_Spec{Config: parent}}

		merged := GetMergedServiceConfig(child, svc)
		assert.Nil(t, merged.GetHttp().Failover)
		assert.True(t, merged.GetHttp().EnableRequestBuffering)
		assert.Equal(t, "https://child.example.com", merged.Upstream.GetUrl())
		assert.Equal(t, []string{"child"}, parent.GetHttp().Failover.Configs)

		child.Type = &corev1.Service_Spec_Config_Http{Http: &corev1.Service_Spec_Config_HTTP{
			Failover: &corev1.Service_Spec_Config_HTTP_Failover{
				Configs: []string{"default"},
			},
		}}

		merged = GetMergedServiceConfig(child, svc)
		assert.Equal(t, []string{"default"}, merged.GetHttp().Failover.Configs)
		assert.Empty(t, merged.GetHttp().Failover.StatusCodes)
		assert.NotSame(t, child.GetHttp().Failover, merged.GetHttp().Failover)
		assert.Equal(t, []string{"child"}, parent.GetHttp().Failover.Configs)
	}

	{
		parent := &corev1.Service_Spec_Config{
			Name: "parent",
			Type: &corev1.Service_Spec_Config_Llm{Llm: &corev1.Service_Spec_Config_LLM{
				Failover: &corev1.Service_Spec_Config_HTTP_Failover{
					Configs: []string{"child"},
				},
				Model: &corev1.Service_Spec_Config_LLM_Model{
					Type: &corev1.Service_Spec_Config_LLM_Model_Value{Value: "model"},
				},
			}},
		}
		child := &corev1.Service_Spec_Config{
			Name: "child", Parent: "parent",
		}
		svc := &corev1.Service{Spec: &corev1.Service_Spec{
			DynamicConfig: &corev1.Service_Spec_DynamicConfig{Configs: []*corev1.Service_Spec_Config{
				parent, child,
			}},
		}}

		merged := GetMergedServiceConfig(child, svc)
		assert.Nil(t, merged.GetLlm().Failover)
		assert.Equal(t, "model", merged.GetLlm().Model.GetValue())

		child.Type = &corev1.Service_Spec_Config_Llm{Llm: &corev1.Service_Spec_Config_LLM{
			Failover: &corev1.Service_Spec_Config_HTTP_Failover{
				Configs:     []string{"parent"},
				IsDisabled:  true,
				StatusCodes: []int32{503},
			},
		}}

		merged = GetMergedServiceConfig(child, svc)
		assert.Equal(t, []string{"parent"}, merged.GetLlm().Failover.Configs)
		assert.Equal(t, []int32{503}, merged.GetLlm().Failover.StatusCodes)
		assert.True(t, merged.GetLlm().Failover.IsDisabled)
	}

	{
		cfg := &corev1.Service_Spec_Config{
			Name: "child",
			Type: &corev1.Service_Spec_Config_Http{Http: &corev1.Service_Spec_Config_HTTP{
				Failover: &corev1.Service_Spec_Config_HTTP_Failover{
					Configs: []string{"default"},
				},
			}},
		}
		svc := &corev1.Service{Spec: &corev1.Service_Spec{}}
		assert.Same(t, cfg, GetMergedServiceConfig(cfg, svc))
	}
}
