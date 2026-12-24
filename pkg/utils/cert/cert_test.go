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

package utils_cert

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"net"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGenerateCARoot(t *testing.T) {
	ca, err := GenerateCARoot()
	assert.Nil(t, err)
	assert.True(t, ca.Certificate.IsCA)
	assert.True(t, ca.Certificate.BasicConstraintsValid)
	assert.True(t, time.Now().Add(-1*time.Minute).Before(ca.Certificate.NotBefore))
	assert.True(t, time.Now().After(ca.Certificate.NotBefore))
	assert.Equal(t, ca.Certificate.KeyUsage&x509.KeyUsageCertSign, x509.KeyUsageCertSign)
}

func TestParseX509LeafCertificateChainPEM(t *testing.T) {
	ca, err := GenerateCARoot()
	assert.Nil(t, err)

	caPEM, err := ca.GetCertPEM()
	assert.Nil(t, err)

	_, err = ParseX509LeafCertificateChainPEM([]byte(caPEM))
	assert.Nil(t, err)

}

func TestParsePrivateKeyPEM(t *testing.T) {
	ca, err := GenerateCARoot()
	assert.Nil(t, err)

	caPEM, err := ca.GetPrivateKeyPEM()
	assert.Nil(t, err)

	_, err = ParsePrivateKeyPEM([]byte(caPEM))
	assert.Nil(t, err)

}

func newTstServerCertificate(t *testing.T, key crypto.Signer, edit func(crt *x509.Certificate)) ([]byte, []byte) {
	t.Helper()
	serial, err := GenerateSerialNumber()
	require.Nil(t, err)
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "example.com"},
		DNSNames:     []string{"example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	if edit != nil {
		edit(template)
	}
	crt, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.Nil(t, err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	require.Nil(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: crt}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
}

func TestValidateServerCertificate(t *testing.T) {
	t.Setenv("GODEBUG", "rsa1024min=0")
	newRSA := func(bits int) crypto.Signer {
		key, err := rsa.GenerateKey(rand.Reader, bits)
		require.Nil(t, err)
		return key
	}
	newECDSA := func(curve elliptic.Curve) crypto.Signer {
		key, err := ecdsa.GenerateKey(curve, rand.Reader)
		require.Nil(t, err)
		return key
	}
	_, ed25519Key, err := ed25519.GenerateKey(rand.Reader)
	require.Nil(t, err)
	p256 := newECDSA(elliptic.P256())
	rsa2048 := newRSA(2048)
	noNames := func(crt *x509.Certificate) {
		crt.Subject = pkix.Name{Organization: []string{"example"}}
		crt.DNSNames = nil
	}

	for _, tc := range []struct {
		name string
		key  crypto.Signer
		edit func(crt *x509.Certificate)
		err  string
	}{
		{"RSA2048", rsa2048, nil, ""},
		{"P256", p256, nil, ""},
		{"P384", newECDSA(elliptic.P384()), nil, ""},
		{"P521", newECDSA(elliptic.P521()), nil, ""},
		{"Ed25519", ed25519Key, nil, ""},
		{"Expired", p256, func(crt *x509.Certificate) { crt.NotAfter = time.Now().Add(-time.Minute) }, ""},
		{"NotYetValid", p256, func(crt *x509.Certificate) { crt.NotBefore = time.Now().Add(time.Minute) }, ""},
		{"NoKeyUsage", p256, func(crt *x509.Certificate) { crt.KeyUsage = 0 }, ""},
		{"RSAKeyEncipherment", rsa2048, func(crt *x509.Certificate) { crt.KeyUsage = x509.KeyUsageKeyEncipherment }, ""},
		{"OnlyCommonName", p256, func(crt *x509.Certificate) { crt.DNSNames = nil }, ""},
		{"OnlyDNSName", p256, func(crt *x509.Certificate) { crt.Subject = pkix.Name{} }, ""},
		{"OnlyIPAddress", p256, func(crt *x509.Certificate) {
			noNames(crt)
			crt.IPAddresses = []net.IP{net.ParseIP("192.0.2.1")}
		}, ""},
		{"OnlyURI", p256, func(crt *x509.Certificate) {
			noNames(crt)
			crt.URIs = []*url.URL{{Scheme: "spiffe", Host: "example.com"}}
		}, ""},
		{"RSA1024", newRSA(1024), nil, "at least 2048 bits"},
		{"P224", newECDSA(elliptic.P224()), nil, "Unsupported ECDSA curve"},
		{"NoDigitalSignature", p256, func(crt *x509.Certificate) { crt.KeyUsage = x509.KeyUsageCertSign }, "digital signature"},
		{"NoNames", p256, noNames, "neither a common name"},
		{"MustStaple", p256, func(crt *x509.Certificate) {
			crt.ExtraExtensions = []pkix.Extension{{Id: oidTLSFeature, Value: []byte{0x30, 0x03, 0x02, 0x01, 0x05}}}
		}, "must-staple"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chain, key := newTstServerCertificate(t, tc.key, tc.edit)
			err := ValidateServerCertificate(chain, key)
			if tc.err == "" {
				assert.Nil(t, err, "%+v", err)
			} else {
				assert.ErrorContains(t, err, tc.err)
			}
		})
	}
}

func TestValidateServerCertificateChain(t *testing.T) {
	newKey := func() crypto.Signer {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.Nil(t, err)
		return key
	}
	crt, key := newTstServerCertificate(t, newKey(), nil)
	otherCrt, otherKey := newTstServerCertificate(t, newKey(), nil)
	concat := func(items ...[]byte) []byte {
		var ret []byte
		for _, item := range items {
			ret = append(ret, item...)
		}
		return ret
	}

	for _, tc := range []struct {
		name       string
		chain, key []byte
		valid      bool
	}{
		{"Valid", crt, key, true},
		{"ValidChain", concat(crt, otherCrt), key, true},
		{"LeadingText", concat([]byte("subject=example.com\n"), crt), key, true},
		{"Empty", nil, nil, false},
		{"MissingCertificate", nil, key, false},
		{"MissingPrivateKey", crt, nil, false},
		{"NotPEM", []byte("certificate"), []byte("key"), false},
		{"MismatchedPair", crt, otherKey, false},
		{"MismatchedLeaf", concat(otherCrt, crt), key, false},
		{"TruncatedLeaf", crt[:len(crt)/2], key, false},
		{"TruncatedIntermediate", concat(crt, otherCrt[:len(otherCrt)/2]), key, false},
		{"InvalidIntermediate", concat(crt, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("invalid")})), key, false},
		{"Swapped", key, crt, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateServerCertificate(tc.chain, tc.key)
			assert.Equal(t, tc.valid, err == nil, "%+v", err)
			if err != nil {
				assert.NotContains(t, err.Error(), "PRIVATE KEY-----")
			}
		})
	}
}
