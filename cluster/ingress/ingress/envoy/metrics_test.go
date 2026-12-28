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

package envoy

import (
	"context"
	"crypto/elliptic"
	"crypto/x509"
	"fmt"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/common/metrics/metricstest"
	"github.com/octelium/octelium/pkg/apiutils/ucorev1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestSnapshotMetrics(t *testing.T) {
	t.Setenv("OCTELIUM_REGION_NAME", "region")
	r := metricstest.New(t)
	synctest.Test(t, func(t *testing.T) {
		b := &tstBackend{}
		s := newTstServer(t, b)
		getAge := func() float64 {
			points := r.ListPoints(metrics.IngressSnapshotAge.Definition)
			require.Len(t, points, 1)
			return points[0].Value
		}
		assert.Empty(t, r.ListPoints(metrics.IngressSnapshotAge.Definition))

		b.set(true)
		require.NotNil(t, s.doSnapshot(t.Context()))
		assert.Empty(t, r.ListPoints(metrics.IngressSnapshotAge.Definition))

		b.set(false)
		require.Nil(t, s.doSnapshot(t.Context()))
		assert.Zero(t, getAge())
		time.Sleep(1500 * time.Millisecond)
		assert.Equal(t, 1.5, getAge())

		b.set(true)
		require.NotNil(t, s.doSnapshot(t.Context()))

		ctx, cancel := context.WithDeadline(t.Context(), time.Now())
		defer cancel()
		require.NotNil(t, s.doSnapshot(ctx))

		ctx, cancel = context.WithCancel(t.Context())
		cancel()
		require.NotNil(t, s.doSnapshot(ctx))
		assert.Equal(t, 1.5, getAge())

		b.set(false)
		require.Nil(t, s.doSnapshot(t.Context()))
		assert.Zero(t, getAge())

		for outcome, want := range map[string]float64{
			metrics.OutcomeSuccess:   2,
			metrics.OutcomeFailure:   3,
			metrics.OutcomeCancelled: 1,
		} {
			assert.Equal(t, want, r.GetValue(metrics.IngressSnapshotUpdates.Definition,
				metrics.AttrOutcome.String(outcome)), "%s", outcome)
		}
		assert.Equal(t, float64(6), r.GetValue(metrics.IngressSnapshotUpdates.Definition))
		assert.Equal(t, 6, r.GetCount(metrics.IngressSnapshotDuration.Definition))
	})
}

func TestCertificateMetricsUnpublished(t *testing.T) {
	t.Setenv("OCTELIUM_REGION_NAME", "region")
	r := metricstest.New(t)
	b := &tstBackend{}
	s := newTstServer(t, b)
	getExpiration := func() time.Duration {
		points := r.ListPoints(metrics.CertificateValidityRemaining.Definition)
		require.Len(t, points, 1)
		return time.Duration(points[0].Value * float64(time.Second)).Round(time.Hour)
	}
	newCertificate := func(curve elliptic.Curve, validity time.Duration) *corev1.Secret {
		return newTstCertificate(t, "crt-ns-default", curve, func(crt *x509.Certificate) {
			crt.NotAfter = time.Now().Add(validity)
		})
	}
	published, unpublished := newCertificate(elliptic.P256(), 24*time.Hour), newCertificate(elliptic.P256(), 48*time.Hour)

	b.setCerts(published)
	require.Nil(t, s.doSnapshot(t.Context()))
	assert.Equal(t, 24*time.Hour, getExpiration())

	b.set(false, "invalid\xff")
	b.setCerts(unpublished)
	require.NotNil(t, s.doSnapshot(t.Context()))
	assert.Equal(t, 24*time.Hour, getExpiration(), "the metrics must describe the certificates that Envoy uses")
	require.Len(t, s.certs, 1)
	assert.True(t, proto.Equal(published, s.certs["crt-ns-default"]))

	b.set(false)
	b.setCerts(newCertificate(elliptic.P224(), 72*time.Hour))
	require.Nil(t, s.doSnapshot(t.Context()))
	assert.True(t, proto.Equal(published, s.certs["crt-ns-default"]), "the fallback must be a certificate that was published")
	assert.Equal(t, 24*time.Hour, getExpiration())
	assert.Equal(t, 1.0, r.GetValue(metrics.CertificateUnusableCount.Definition))
}

func TestCertificateMetrics(t *testing.T) {
	r := metricstest.New(t)
	getUnusable := func() float64 {
		points := r.ListPoints(metrics.CertificateUnusableCount.Definition)
		require.Len(t, points, 1)
		return points[0].Value
	}
	getRemaining := func() map[string]time.Duration {
		ret := make(map[string]time.Duration)
		for _, point := range r.ListPoints(metrics.CertificateValidityRemaining.Definition) {
			name, ok := point.Attributes.Value(metrics.AttrCertificateName)
			require.True(t, ok)
			ret[name.AsString()] = time.Duration(point.Value * float64(time.Second)).Round(time.Second)
		}
		return ret
	}

	synctest.Test(t, func(t *testing.T) {
		newCertificate := func(name string, curve elliptic.Curve, validity time.Duration) *corev1.Secret {
			return newTstCertificate(t, name, curve, func(crt *x509.Certificate) {
				crt.NotAfter = time.Now().Add(validity)
			})
		}
		s := newTstServer(t, nil)
		assert.Empty(t, r.ListPoints(metrics.CertificateUnusableCount.Definition))
		assert.Empty(t, getRemaining())

		s.setCerts(s.getCerts(nil))
		assert.Zero(t, getUnusable())
		assert.Empty(t, getRemaining())

		cluster := newCertificate("crt-ns-default", elliptic.P256(), 3*time.Hour)
		namespace := newCertificate("crt-ns-production", elliptic.P256(), time.Hour)
		s.setCerts(s.getCerts([]*corev1.Secret{cluster, namespace}))
		assert.Zero(t, getUnusable())
		assert.Equal(t, map[string]time.Duration{"ns-default": 3 * time.Hour, "ns-production": time.Hour}, getRemaining())

		time.Sleep(2 * time.Hour)
		assert.Equal(t, map[string]time.Duration{"ns-default": time.Hour, "ns-production": -time.Hour}, getRemaining())

		invalid := newCertificate("crt-ns-production", elliptic.P224(), 24*time.Hour)
		s.setCerts(s.getCerts([]*corev1.Secret{cluster, invalid, newCertificate("crt-new", elliptic.P224(), time.Hour)}))
		assert.Equal(t, float64(2), getUnusable())
		assert.Equal(t, map[string]time.Duration{"ns-default": time.Hour, "ns-production": -time.Hour}, getRemaining())

		renewed := newCertificate("crt-ns-production", elliptic.P256(), 24*time.Hour)
		s.setCerts(s.getCerts([]*corev1.Secret{cluster, renewed}))
		assert.Zero(t, getUnusable())
		assert.Equal(t, map[string]time.Duration{"ns-default": time.Hour, "ns-production": 24 * time.Hour}, getRemaining())

		s.setCerts(s.getCerts([]*corev1.Secret{cluster}))
		assert.Equal(t, map[string]time.Duration{"ns-default": time.Hour}, getRemaining())

		r = metricstest.New(t)
		s = newTstServer(t, nil)
		s.setCerts(s.getCerts([]*corev1.Secret{invalid}))
		assert.Equal(t, float64(1), getUnusable())
		assert.Empty(t, getRemaining())
	})

	t.Run("Leaf", func(t *testing.T) {
		r = metricstest.New(t)
		s := newTstServer(t, nil)
		crt := newTstCertificate(t, "crt-ns-default", elliptic.P256(), nil)
		issuer := newTstCertificate(t, "issuer", elliptic.P256(), func(crt *x509.Certificate) {
			crt.NotAfter = time.Now().Add(time.Minute)
		})
		ucorev1.ToSecret(crt).SetCertificate(
			ucorev1.ToSecret(crt).GetSpecValueStr()+ucorev1.ToSecret(issuer).GetSpecValueStr(),
			ucorev1.ToSecret(crt).GetValueStr())
		s.setCerts(s.getCerts([]*corev1.Secret{crt}))
		assert.Zero(t, getUnusable())
		assert.InDelta(t, time.Hour, getRemaining()["ns-default"], float64(10*time.Second))
	})

	t.Run("FrontProxy", func(t *testing.T) {
		r = metricstest.New(t)
		s := newTstServer(t, nil)
		s.hasFrontProxy = true
		s.setCerts(s.getCerts([]*corev1.Secret{newTstCertificate(t, "crt-ns-default", elliptic.P256(), nil)}))
		assert.Empty(t, r.ListPoints(metrics.CertificateUnusableCount.Definition))
		assert.Empty(t, getRemaining())
	})

	t.Run("Limit", func(t *testing.T) {
		r = metricstest.New(t)
		s := newTstServer(t, nil)
		var items []*corev1.Secret
		for i := range maxCertExpirations + 10 {
			items = append(items, newTstCertificate(t, fmt.Sprintf("crt-ns-%d", i), elliptic.P256(), func(crt *x509.Certificate) {
				crt.NotAfter = time.Now().Add(1000*time.Hour - time.Duration(i)*time.Hour)
			}))
		}
		s.setCerts(s.getCerts(items))
		assert.Len(t, s.certs, len(items))
		remaining := getRemaining()
		assert.Len(t, remaining, maxCertExpirations)
		assert.NotContains(t, remaining, "ns-9")
		assert.Contains(t, remaining, "ns-10")
		assert.Contains(t, remaining, fmt.Sprintf("ns-%d", len(items)-1))
	})

	t.Run("LimitSameExpiration", func(t *testing.T) {
		var items []*corev1.Secret
		expiresAt := time.Now().Add(time.Hour)
		for i := range maxCertExpirations + 10 {
			items = append(items, newTstCertificate(t, fmt.Sprintf("crt-ns-%03d", i), elliptic.P256(), func(crt *x509.Certificate) {
				crt.NotAfter = expiresAt
			}))
		}
		want := getCertExpirations(items)
		assert.Equal(t, "ns-000", want[0].name)
		slices.Reverse(items)
		assert.Equal(t, want, getCertExpirations(items), "the order of the list must not change the reported names")
	})

	t.Run("Invalid", func(t *testing.T) {
		assert.Empty(t, getCertExpirations([]*corev1.Secret{{Metadata: &metav1.Metadata{Name: "crt-empty"}}}))
	})
}
