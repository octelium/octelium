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

package vutils

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/cluster/common/tests"
	"github.com/octelium/octelium/cluster/common/vutils"
	"github.com/octelium/octelium/pkg/apiutils/ucorev1"
	"github.com/octelium/octelium/pkg/common/pbutils"
	utils_cert "github.com/octelium/octelium/pkg/utils/cert"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
)

func TestServiceNamesAndAddresses(t *testing.T) {
	for _, namespace := range []string{"default", "namespace"} {
		svc := &corev1.Service{Metadata: &metav1.Metadata{Name: "service." + namespace}, Status: &corev1.Service_Status{NamespaceRef: &metav1.ObjectReference{Name: namespace}}}
		prefix := "service"
		if namespace != "default" {
			prefix += "." + namespace
		}
		assert.Equal(t, prefix+".example.com", vutils.GetServicePublicFQDN(svc, "example.com"))
		assert.Equal(t, prefix+".local.example.com", vutils.GetServicePrivateFQDN(svc, "example.com"))
		assert.Equal(t, svc.Metadata.Name, vutils.GetServiceFullName(svc))
	}
	assert.Empty(t, vutils.GetServiceFullNameFromName("service.namespace.extra"))
	for _, tc := range []struct {
		network *metav1.DualStackNetwork
		index   int
		v4, v6  string
	}{
		{&metav1.DualStackNetwork{V4: "10.0.0.0/30", V6: "fd00::/126"}, 1, "10.0.0.1", "fd00::1"},
		{&metav1.DualStackNetwork{V4: "10.0.0.0/30"}, 3, "10.0.0.3", ""},
		{&metav1.DualStackNetwork{V6: "fd00::/126"}, 0, "", "fd00::"},
		{&metav1.DualStackNetwork{}, 1, "", ""},
	} {
		res, err := vutils.GetDualStackIPByIndex(tc.network, tc.index)
		assert.Nil(t, err)
		assert.Equal(t, tc.v4, res.Ipv4)
		assert.Equal(t, tc.v6, res.Ipv6)
	}
	for _, network := range []*metav1.DualStackNetwork{
		{V4: "invalid"}, {V6: "invalid"}, {V4: "10.0.0.0/30"}, {V6: "fd00::/126"},
	} {
		res, err := vutils.GetDualStackIPByIndex(network, 4)
		assert.NotNil(t, err)
		assert.Nil(t, res)
	}
}

func TestResourceAndHashHelpers(t *testing.T) {
	assert.Equal(t, "core/v1", vutils.GetApiVersion("core", "v1"))
	api, version := vutils.SplitApiVersion("core/v1")
	assert.Equal(t, "core", api)
	assert.Equal(t, "v1", version)
	api, version = vutils.SplitApiVersion("core")
	assert.Equal(t, "core", api)
	assert.Empty(t, version)
	obj, err := vutils.NewResourceObject(ucorev1.API, "v1", ucorev1.KindUser)
	assert.Nil(t, err)
	assert.IsType(t, &corev1.User{}, obj)
	list, err := vutils.NewResourceObjectList(ucorev1.API, "v1", ucorev1.KindUser)
	assert.Nil(t, err)
	assert.IsType(t, &corev1.UserList{}, list)
	_, err = vutils.NewResourceObject("invalid", "v1", "User")
	assert.NotNil(t, err)
	_, err = vutils.NewResourceObjectList("invalid", "v1", "User")
	assert.NotNil(t, err)
	assert.Empty(t, vutils.GetResourceName(nil))
	assert.Empty(t, vutils.GetResourceName(&corev1.User{}))
	assert.Equal(t, "user", vutils.GetResourceName(&corev1.User{Metadata: &metav1.Metadata{Name: "user"}}))
	assert.Equal(t, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", vutils.Sha256SumHex([]byte("abc")))
	assert.Equal(t, fmt.Sprintf("%x", vutils.Sha256Sum([]byte("abc"))), vutils.Sha256SumHex([]byte("abc")))
	for _, tc := range []struct {
		uid     string
		version uuid.Version
	}{{vutils.UUIDv4(), 4}, {vutils.UUIDv7(), 7}} {
		uid, err := uuid.Parse(tc.uid)
		assert.Nil(t, err)
		assert.Equal(t, tc.version, uid.Version())
	}
	log := vutils.GenerateLog()
	assert.Equal(t, ucorev1.KindAccessLog, log.Kind)
	assert.NotEmpty(t, log.Metadata.Id)
	assert.True(t, log.Metadata.CreatedAt.IsValid())
	assert.NotEqual(t, log.Metadata.Id, vutils.GenerateLogID())
	assert.NotNil(t, log.Entry)
	assert.True(t, vutils.MustParseTime("invalid").IsZero())
	_, err = time.Parse(time.RFC3339Nano, vutils.NowRFC3339Nano())
	assert.Nil(t, err)
	assert.Equal(t, "X-Octelium-Client-Address", vutils.GetDownstreamIPHeaderCanonical())
}

func TestFilesystemHelpers(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "file")
	assert.Nil(t, os.WriteFile(path, []byte("data"), 0600))
	assert.True(t, vutils.DirExists(dir))
	assert.False(t, vutils.FileExists(dir))
	assert.True(t, vutils.FileExists(path))
	assert.False(t, vutils.DirExists(path))
	assert.True(t, vutils.FSPathExists(path))
	exists, err := vutils.FSPathExistent(path)
	assert.Nil(t, err)
	assert.True(t, exists)
	missing := filepath.Join(dir, "missing")
	assert.False(t, vutils.FSPathExists(missing))
	assert.False(t, vutils.FileExists(missing))
	assert.False(t, vutils.DirExists(missing))
	exists, err = vutils.FSPathExistent(missing)
	assert.Nil(t, err)
	assert.False(t, exists)
	exists, err = vutils.FSPathExistent("\x00")
	assert.NotNil(t, err)
	assert.False(t, exists)
}

func TestCertificateReadiness(t *testing.T) {
	sec := &corev1.Secret{Metadata: &metav1.Metadata{Name: vutils.ClusterCertSecretName, SystemLabels: map[string]string{"octelium-cert": "true"}}}
	assert.False(t, vutils.IsCertReady(sec))
	crt, err := utils_cert.GenerateSelfSignedCert("example.com", []string{"example.com"}, time.Hour)
	assert.Nil(t, err)
	ucorev1.ToSecret(sec).SetCertificate(string(crt.MustGetCertPEM()), string(crt.MustGetPrivateKeyPEM()))
	assert.True(t, vutils.IsCertReady(sec))
	assert.True(t, vutils.IsClusterCertAndReady(sec))
	assert.True(t, vutils.IsClusterCertAndReadyWithNamespace(sec, "default"))
	assert.True(t, vutils.IsOcteliumCert(sec))
	assert.False(t, vutils.IsClusterCertAndReadyWithNamespace(sec, "other"))
	sec.Metadata.Name = "other"
	assert.False(t, vutils.IsClusterCertAndReady(sec))
	sec.Metadata.SystemLabels = nil
	assert.False(t, vutils.IsOcteliumCert(sec))
	ucorev1.ToSecret(sec).SetCertificate("invalid", string(crt.MustGetPrivateKeyPEM()))
	assert.False(t, vutils.IsCertReady(sec))
	ucorev1.ToSecret(sec).SetCertificate(string(crt.MustGetCertPEM()), "invalid")
	assert.False(t, vutils.IsCertReady(sec))
}

func TestGatewayToUser(t *testing.T) {
	newGW := func(publicKey, presharedKeyPublicKey string) *corev1.Gateway {
		return &corev1.Gateway{
			Status: &corev1.Gateway_Status{
				Id:        "gw123456",
				Hostname:  "octelium-gw-gw123456.example.com",
				PublicIPs: []string{"1.2.3.4"},
				Cidr: &metav1.DualStackNetwork{
					V4: "10.0.0.0/24",
					V6: "fd00::/112",
				},
				Wireguard: &corev1.Gateway_Status_WireGuard{
					Port:                  53820,
					PublicKey:             publicKey,
					PresharedKeyPublicKey: presharedKeyPublicKey,
				},
			},
		}
	}

	{
		gw := vutils.GatewayToUser(newGW("pub-1", ""))
		assert.Equal(t, "gw123456", gw.Id)
		assert.Equal(t, "octelium-gw-gw123456.example.com", gw.Hostname)
		assert.Equal(t, []string{"1.2.3.4"}, gw.Addresses)
		assert.Equal(t, []string{"10.0.0.0/24", "fd00::/112"}, gw.CIDRs)
		assert.Equal(t, int32(53820), gw.Wireguard.Port)
		assert.Equal(t, "pub-1", gw.Wireguard.PublicKey)
		assert.False(t, gw.Wireguard.UsePresharedKey)
		assert.Nil(t, gw.Quicv0)
	}

	{
		gw := vutils.GatewayToUser(newGW("pub-1", "pub-1"))
		assert.True(t, gw.Wireguard.UsePresharedKey)
	}

	{
		gw := vutils.GatewayToUser(newGW("pub-2", "pub-1"))
		assert.False(t, gw.Wireguard.UsePresharedKey)
	}

	{
		gw := vutils.GatewayToUser(newGW("", ""))
		assert.False(t, gw.Wireguard.UsePresharedKey)
	}
}

func TestGetServiceFullNameFromName(t *testing.T) {

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})

	{
		assert.Equal(t, "nginx.default", vutils.GetServiceFullNameFromName("nginx"))
		assert.Equal(t, "nginx.test", vutils.GetServiceFullNameFromName("nginx.test"))

		assert.Equal(t, "", vutils.GetServiceFullNameFromName(""))
	}
	{
		svc := utilrand.GetRandomStringCanonical(8)
		ns := utilrand.GetRandomStringCanonical(8)

		assert.Equal(t, fmt.Sprintf("%s.default", svc), vutils.GetServiceFullNameFromName(svc))
		assert.Equal(t, fmt.Sprintf("%s.%s", svc, ns), vutils.GetServiceFullNameFromName(fmt.Sprintf("%s.%s", svc, ns)))
	}
}

func TestSetRegionPublicHostName(t *testing.T) {
	{
		r := &corev1.Region{
			Metadata: &metav1.Metadata{
				Name: "aws-eu-1",
				Uid:  "0b5e6d0e-6a1f-4c1d-9b3e-3f2a9c1b7e4d",
			},
			Status: &corev1.Region_Status{PublicHostname: "_r-aws-eu-1"},
		}
		vutils.SetRegionPublicHostName(r)
		assert.Equal(t, "octelium-region-3f2a9c1b7e4d", r.Status.PublicHostname)

		vutils.SetRegionPublicHostName(r)
		assert.Equal(t, "octelium-region-3f2a9c1b7e4d", r.Status.PublicHostname)
	}
	{
		name := utilrand.GetRandomStringCanonical(40)
		uid := vutils.UUIDv4()
		r := &corev1.Region{
			Metadata: &metav1.Metadata{Name: name, Uid: uid},
			Status:   &corev1.Region_Status{},
		}
		vutils.SetRegionPublicHostName(r)
		assert.Equal(t, fmt.Sprintf("octelium-region-%s", strings.Split(uid, "-")[4]), r.Status.PublicHostname)
		assert.False(t, strings.Contains(r.Status.PublicHostname, name))
		assert.False(t, strings.Contains(r.Status.PublicHostname, "_"))
		assert.Equal(t, 28, len(r.Status.PublicHostname))
	}
}

func TestPortWaitContext(t *testing.T) {
	for _, mode := range []string{"cancelled", "occupied", "released", "available", "settling", "legacy"} {
		t.Run(mode, func(t *testing.T) {
			listener, err := net.Listen("tcp", ":0")
			require.NoError(t, err)
			t.Cleanup(func() { listener.Close() })
			_, textPort, err := net.SplitHostPort(listener.Addr().String())
			require.NoError(t, err)
			port, err := strconv.Atoi(textPort)
			require.NoError(t, err)
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			switch mode {
			case "cancelled":
				cancel()
			case "occupied":
				ctx, cancel = context.WithTimeout(ctx, 25*time.Millisecond)
				defer cancel()
			case "released":
				time.AfterFunc(50*time.Millisecond, func() { listener.Close() })
			default:
				require.NoError(t, listener.Close())
			}
			if mode == "settling" {
				time.AfterFunc(25*time.Millisecond, cancel)
			}
			started := time.Now()
			if mode == "legacy" {
				err = vutils.WaitUntilPortIsAvailable(port)
			} else {
				err = vutils.WaitUntilPortIsAvailableContext(ctx, port)
			}
			switch mode {
			case "cancelled", "settling":
				require.ErrorIs(t, err, context.Canceled)
			case "occupied":
				require.ErrorIs(t, err, context.DeadlineExceeded)
			default:
				require.NoError(t, err)
				again, err := net.Listen("tcp", net.JoinHostPort("", textPort))
				require.NoError(t, err)
				require.NoError(t, again.Close())
			}
			assert.Less(t, time.Since(started), 1500*time.Millisecond)
		})
	}
}

func TestGetClientVersionFromUserAgent(t *testing.T) {
	for _, tc := range []struct {
		userAgent string
		version   string
	}{
		{userAgent: "octelium-cli/v0.47.0 grpc-go/1.85.0", version: "v0.47.0"},
		{userAgent: "octelium-cli/0.47.0 grpc-go/1.85.0", version: "0.47.0"},
		{userAgent: "octelium-cli/1.2.3 linux", version: "1.2.3"},
		{userAgent: "octelium-cli/v1.2.3-rc.1 grpc-go/1.85.0", version: "v1.2.3-rc.1"},
		{userAgent: "octelium-cli/v0.0.0-dev+0a1b2c3d4e5f grpc-go/1.85.0", version: "v0.0.0-dev+0a1b2c3d4e5f"},
		{userAgent: "octelium-cli/v0.0.0-dev grpc-go/1.85.0", version: "v0.0.0-dev"},
		{userAgent: "octelium-cli/v1.2.3", version: "v1.2.3"},
		{userAgent: "octelium-cli/v1.2.3(linux; amd64) grpc-go/1.85.0", version: "v1.2.3"},
		{userAgent: "octelium-cli/v1.2.3 (linux; amd64) grpc-go/1.85.0", version: "v1.2.3"},
		{userAgent: "tool/1.0 (octelium-cli/9.9.9) octelium-cli/v1.2.3", version: "v1.2.3"},
		{userAgent: "tool/1.0 octelium-cli/v1.2.3 grpc-go/1.85.0", version: "v1.2.3"},
		{userAgent: "octelium-cli/v1.2.3 octelium-cli/v4.5.6", version: "v1.2.3"},
		{userAgent: "  octelium-cli/v1.2.3\tgrpc-go/1.85.0  ", version: "v1.2.3"},
		{userAgent: "octelium-cli/ grpc-go/1.85.0"},
		{userAgent: "octelium-cli grpc-go/1.85.0"},
		{userAgent: "grpc-go/1.84.0"},
		{userAgent: "cordium/v0.12.0 grpc-go/1.85.0"},
		{userAgent: "cordium-go grpc-go/1.85.0"},
		{userAgent: "octelium-go grpc-go/1.85.0"},
		{userAgent: "octelium-clix/v1.2.3"},
		{userAgent: "Octelium-Cli/v1.2.3"},
		{userAgent: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0 Safari/537.36"},
		{userAgent: "(octelium-cli/v1.2.3) grpc-go/1.85.0"},
		{userAgent: "(unclosed octelium-cli/v1.2.3"},
		{userAgent: "octelium-cli/v1.2.3)"},
		{userAgent: "octelium-cli/v1.2"},
		{userAgent: "octelium-cli/1.2.3.4"},
		{userAgent: "octelium-cli/latest"},
		{userAgent: "octelium-cli/v1.2.3/extra"},
		{userAgent: "octelium-cli/v1.2.3-"},
		{userAgent: "octelium-cli/v1.2.3+"},
		{userAgent: "octelium-cli/v1.2.3-rc..1"},
		{userAgent: "octelium-cli/v1.2.3-<script>"},
		{userAgent: "octelium-cli/v1.2.3 octelium-cli/v4.5.6" + strings.Repeat("a", 200), version: "v1.2.3"},
		{userAgent: "octelium-cli/invalid octelium-cli/v4.5.6"},
		{userAgent: fmt.Sprintf("octelium-cli/v1.2.3-%s", strings.Repeat("a", 57)), version: "v1.2.3-" + strings.Repeat("a", 57)},
		{userAgent: fmt.Sprintf("octelium-cli/v1.2.3-%s", strings.Repeat("a", 58))},
		{userAgent: ""},
	} {
		assert.Equal(t, tc.version, vutils.GetClientVersionFromUserAgent(tc.userAgent), "%q", tc.userAgent)
	}
}

func TestReplaceInvalidUTF8(t *testing.T) {
	for _, itm := range []struct {
		name string
		in   proto.Message
		want proto.Message
	}{
		{
			name: "request context",
			in: &corev1.RequestContext{
				Request: &corev1.RequestContext_Request{
					Ip: "1.2.3.4\xff",
					Type: &corev1.RequestContext_Request_Http{
						Http: &corev1.RequestContext_Request_HTTP{
							Path:        "/admin/\xff",
							Uri:         "/admin/%FF?q=\xff\xfe",
							Method:      "GET",
							Headers:     map[string]string{"x-a": "a\xffb", "x-b": "valid"},
							QueryParams: map[string]string{"q\xff": "1", "q\xfe": "2", "k": "caf\xe9"},
							Body:        []byte("\xff"),
							BodyMap: &structpb.Struct{Fields: map[string]*structpb.Value{
								"name": {Kind: &structpb.Value_StringValue{StringValue: "caf\xe9"}},
								"list": structpb.NewListValue(&structpb.ListValue{Values: []*structpb.Value{
									{Kind: &structpb.Value_StringValue{StringValue: "\xff"}},
									structpb.NewNumberValue(1),
								}}),
							}},
						},
					},
				},
			},
			want: &corev1.RequestContext{
				Request: &corev1.RequestContext_Request{
					Ip: "1.2.3.4\uFFFD",
					Type: &corev1.RequestContext_Request_Http{
						Http: &corev1.RequestContext_Request_HTTP{
							Path:        "/admin/\uFFFD",
							Uri:         "/admin/%FF?q=\uFFFD",
							Method:      "GET",
							Headers:     map[string]string{"x-a": "a\uFFFDb", "x-b": "valid"},
							QueryParams: map[string]string{"q\uFFFD": "2", "k": "caf\uFFFD"},
							Body:        []byte("\xff"),
							BodyMap: &structpb.Struct{Fields: map[string]*structpb.Value{
								"name": structpb.NewStringValue("caf\uFFFD"),
								"list": structpb.NewListValue(&structpb.ListValue{Values: []*structpb.Value{
									structpb.NewStringValue("\uFFFD"),
									structpb.NewNumberValue(1),
								}}),
							}},
						},
					},
				},
			},
		},
		{
			name: "valid map key wins",
			in: &corev1.RequestContext_Request_HTTP{
				QueryParams: map[string]string{"q\xff": "1", "q\uFFFD": "2"},
			},
			want: &corev1.RequestContext_Request_HTTP{
				QueryParams: map[string]string{"q\uFFFD": "2"},
			},
		},
		{
			name: "repeated and nested",
			in: &corev1.Secret{
				Kind: "Secret",
				Metadata: &metav1.Metadata{
					Name:   "secret\xff",
					Tags:   []string{"valid", "t\xff"},
					Labels: map[string]string{"l\xff": "v\xff"},
				},
			},
			want: &corev1.Secret{
				Kind: "Secret",
				Metadata: &metav1.Metadata{
					Name:   "secret\uFFFD",
					Tags:   []string{"valid", "t\uFFFD"},
					Labels: map[string]string{"l\uFFFD": "v\uFFFD"},
				},
			},
		},
		{
			name: "valid",
			in: &corev1.Secret{
				Kind:     "Secret",
				Metadata: &metav1.Metadata{Name: "caf\u00e9", Tags: []string{"\uFFFD"}},
			},
			want: &corev1.Secret{
				Kind:     "Secret",
				Metadata: &metav1.Metadata{Name: "caf\u00e9", Tags: []string{"\uFFFD"}},
			},
		},
		{name: "empty", in: &corev1.Secret{}, want: &corev1.Secret{}},
	} {
		t.Run(itm.name, func(t *testing.T) {
			vutils.ReplaceInvalidUTF8(itm.in)
			assert.True(t, proto.Equal(itm.want, itm.in), "%v", itm.in)

			_, err := proto.Marshal(itm.in)
			assert.NoError(t, err)
			_, err = pbutils.ConvertToMap(itm.in)
			assert.NoError(t, err)
		})
	}

	assert.NotPanics(t, func() {
		vutils.ReplaceInvalidUTF8(nil)
		vutils.ReplaceInvalidUTF8((*corev1.Secret)(nil))
	})
}

func TestDualStackIndexAddressCarry(t *testing.T) {
	network := &metav1.DualStackNetwork{V4: "10.20.1.99/16", V6: "fd00::1234/112"}
	before := pbutils.Clone(network)
	for _, tc := range []struct {
		index int
		v4    string
		v6    string
	}{
		{index: 0, v4: "10.20.0.0", v6: "fd00::"},
		{index: 255, v4: "10.20.0.255", v6: "fd00::ff"},
		{index: 256, v4: "10.20.1.0", v6: "fd00::100"},
		{index: 65535, v4: "10.20.255.255", v6: "fd00::ffff"},
	} {
		t.Run(strconv.Itoa(tc.index), func(t *testing.T) {
			got, err := vutils.GetDualStackIPByIndex(network, tc.index)
			require.Nil(t, err)
			assert.Equal(t, &metav1.DualStackIP{Ipv4: tc.v4, Ipv6: tc.v6}, got)
			assert.True(t, pbutils.IsEqual(before, network))
		})
	}
}

func TestDualStackIndexRejectsPartialResult(t *testing.T) {
	for _, tc := range []struct {
		name    string
		network *metav1.DualStackNetwork
	}{
		{name: "IPv6 exhausted", network: &metav1.DualStackNetwork{V4: "10.0.0.0/30", V6: "fd00::/127"}},
		{name: "IPv4 exhausted", network: &metav1.DualStackNetwork{V4: "10.0.0.0/31", V6: "fd00::/126"}},
		{name: "invalid second family", network: &metav1.DualStackNetwork{V4: "10.0.0.0/30", V6: "invalid"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := pbutils.Clone(tc.network)
			got, err := vutils.GetDualStackIPByIndex(tc.network, 2)
			assert.NotNil(t, err)
			assert.Nil(t, got)
			assert.True(t, pbutils.IsEqual(before, tc.network))
		})
	}
}
