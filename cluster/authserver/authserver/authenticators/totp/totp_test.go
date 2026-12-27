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

package totp

import (
	"context"
	"encoding/base32"
	"fmt"
	"testing"
	"time"

	"github.com/octelium/octelium/apis/main/authv1"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/cluster/apiserver/apiserver/admin"
	"github.com/octelium/octelium/cluster/apiserver/apiserver/user"
	"github.com/octelium/octelium/cluster/authserver/authserver/authenticators"
	"github.com/octelium/octelium/cluster/common/tests"
	"github.com/octelium/octelium/cluster/common/tests/tstuser"
	"github.com/octelium/octelium/pkg/apiutils/umetav1"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTOTP(t *testing.T) {

	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	fakeC := tst.C

	cc, err := tst.C.OcteliumC.CoreV1Utils().GetClusterConfig(ctx)
	assert.Nil(t, err)

	adminSrv, err := admin.NewServer(ctx, &admin.Opts{
		OcteliumC:  fakeC.OcteliumC,
		IsEmbedded: true,
	})
	assert.Nil(t, err)
	usrSrv := user.NewServer(tst.C.OcteliumC)

	usr, err := tstuser.NewUser(fakeC.OcteliumC, adminSrv, usrSrv, nil)
	assert.Nil(t, err)

	authn, err := tst.C.OcteliumC.CoreC().CreateAuthenticator(ctx, &corev1.Authenticator{
		Metadata: &metav1.Metadata{
			Name: utilrand.GetRandomStringCanonical(8),
		},
		Spec: &corev1.Authenticator_Spec{
			State: corev1.Authenticator_Spec_ACTIVE,
		},
		Status: &corev1.Authenticator_Status{
			UserRef: umetav1.GetObjectReference(usr.Usr),
		},
	})
	assert.Nil(t, err)

	fctr, err := NewFactor(ctx, &authenticators.Opts{
		ClusterConfig: cc,
		OcteliumC:     tst.C.OcteliumC,
		User:          usr.Usr,
		Authenticator: &corev1.Authenticator{
			Metadata: &metav1.Metadata{
				Name: "auth1",
			},
			Spec:   &corev1.Authenticator_Spec{},
			Status: &corev1.Authenticator_Status{},
		},
	})
	assert.Nil(t, err)

	req, err := fctr.BeginRegistration(ctx, &authenticators.BeginRegistrationReq{})
	assert.Nil(t, err)

	k, err := otp.NewKeyFromURL(req.Response.ChallengeRequest.GetTotp().Url)
	assert.Nil(t, err)

	authn, err = tst.C.OcteliumC.CoreC().UpdateAuthenticator(ctx, authn)
	assert.Nil(t, err)

	{
		passcode, err := totp.GenerateCode(k.Secret(), time.Now())
		assert.Nil(t, err)

		_, err = fctr.FinishRegistration(ctx, &authenticators.FinishRegistrationReq{
			ChallengeRequest: req.Response.ChallengeRequest,
			Resp: &authv1.RegisterAuthenticatorFinishRequest{
				ChallengeResponse: &authv1.ChallengeResponse{
					Type: &authv1.ChallengeResponse_Totp{
						Totp: &authv1.ChallengeResponse_TOTP{
							Response: passcode,
						},
					},
				},
			},
		})

		assert.Nil(t, err)

		authn.Status.SuccessfulAuthentications = authn.Status.SuccessfulAuthentications + 1

		_, err = fctr.Finish(ctx, &authenticators.FinishReq{
			Resp: &authv1.AuthenticateWithAuthenticatorRequest{
				ChallengeResponse: &authv1.ChallengeResponse{
					Type: &authv1.ChallengeResponse_Totp{
						Totp: &authv1.ChallengeResponse_TOTP{
							Response: passcode,
						},
					},
				},
			},
		})

		assert.NotNil(t, err)
		assert.True(t, authenticators.IsErrInvalidAuth(err))
	}

	{
		req, err := fctr.Begin(ctx, &authenticators.BeginReq{})
		assert.Nil(t, err)

		passcode, err := totp.GenerateCode(k.Secret(), time.Now().Add(30*time.Second))
		assert.Nil(t, err)

		_, err = fctr.Finish(ctx, &authenticators.FinishReq{
			ChallengeRequest: req.Response.ChallengeRequest,
			Resp: &authv1.AuthenticateWithAuthenticatorRequest{
				ChallengeResponse: &authv1.ChallengeResponse{
					Type: &authv1.ChallengeResponse_Totp{
						Totp: &authv1.ChallengeResponse_TOTP{
							Response: passcode,
						},
					},
				},
			},
		})

		assert.Nil(t, err)
	}

}

func TestValidateAndGetAcceptedTimeStepRFC6238(t *testing.T) {
	tests := []struct {
		name      string
		secret    string
		algorithm corev1.Authenticator_Status_Info_TOTP_Algorithm
		timestamp int64
		code      string
	}{
		{
			name:      "SHA1",
			secret:    "12345678901234567890",
			algorithm: corev1.Authenticator_Status_Info_TOTP_SHA1,
			timestamp: 59,
			code:      "94287082",
		},
		{
			name:      "SHA256",
			secret:    "12345678901234567890123456789012",
			algorithm: corev1.Authenticator_Status_Info_TOTP_SHA256,
			timestamp: 59,
			code:      "46119246",
		},
		{
			name:      "SHA512",
			secret:    "1234567890123456789012345678901234567890123456789012345678901234",
			algorithm: corev1.Authenticator_Status_Info_TOTP_SHA512,
			timestamp: 59,
			code:      "90693936",
		},
		{
			name:      "LeadingZero",
			secret:    "12345678901234567890",
			algorithm: corev1.Authenticator_Status_Info_TOTP_SHA1,
			timestamp: 1111111109,
			code:      "07081804",
		},
		{
			name:      "LargeTimestamp",
			secret:    "12345678901234567890",
			algorithm: corev1.Authenticator_Status_Info_TOTP_SHA1,
			timestamp: 20000000000,
			code:      "65353130",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts := getValidateOpts(&corev1.Authenticator_Status_Info_TOTP{
				Digits:    8,
				Algorithm: tt.algorithm,
			})
			step, valid, err := validateAndGetAcceptedTimeStep(tt.code,
				base32.StdEncoding.EncodeToString([]byte(tt.secret)), time.Unix(tt.timestamp, 0), opts)
			assert.Nil(t, err)
			assert.True(t, valid)
			assert.Equal(t, uint64(tt.timestamp/30), step)
		})
	}
}

func TestValidateAndGetAcceptedTimeStepSkew(t *testing.T) {
	secret := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"

	for _, period := range []uint{0, 60} {
		for _, delta := range []int64{-2, -1, 0, 1, 2} {
			t.Run(fmt.Sprintf("Period%d/Offset%d", period, delta), func(t *testing.T) {
				effectivePeriod := int64(period)
				if effectivePeriod == 0 {
					effectivePeriod = 30
				}
				currentStep := int64(1234567890) / effectivePeriod
				opts := totp.ValidateOpts{
					Period:    period,
					Skew:      1,
					Digits:    otp.DigitsSix,
					Algorithm: otp.AlgorithmSHA1,
				}
				code, err := totp.GenerateCodeCustom(secret,
					time.Unix((currentStep+delta)*effectivePeriod, 0), opts)
				require.Nil(t, err)

				step, valid, err := validateAndGetAcceptedTimeStep(code, secret,
					time.Unix(currentStep*effectivePeriod+effectivePeriod/2, 0), opts)
				assert.Nil(t, err)
				assert.Equal(t, delta >= -1 && delta <= 1, valid)
				if valid {
					assert.Equal(t, uint64(currentStep+delta), step)
				} else {
					assert.Zero(t, step)
				}
			})
		}
	}
}

func TestValidateAndGetAcceptedTimeStepBoundaries(t *testing.T) {
	secret := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	tests := []struct {
		name     string
		now      time.Time
		codeTime time.Time
		skew     uint
		valid    bool
		step     uint64
	}{
		{name: "BeforeStep", now: time.Unix(89, 999999999), codeTime: time.Unix(90, 0)},
		{name: "StartOfStep", now: time.Unix(90, 0), codeTime: time.Unix(90, 0), valid: true, step: 3},
		{name: "EndOfStep", now: time.Unix(119, 999999999), codeTime: time.Unix(90, 0), valid: true, step: 3},
		{name: "AfterStep", now: time.Unix(120, 0), codeTime: time.Unix(90, 0)},
		{name: "EpochWithSkew", now: time.Unix(0, 0), codeTime: time.Unix(0, 0), skew: 1, valid: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts := totp.ValidateOpts{Period: 30, Skew: tt.skew, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1}
			code, err := totp.GenerateCodeCustom(secret, tt.codeTime, opts)
			require.Nil(t, err)
			step, valid, err := validateAndGetAcceptedTimeStep(code, secret, tt.now, opts)
			assert.Nil(t, err)
			assert.Equal(t, tt.valid, valid)
			assert.Equal(t, tt.step, step)
		})
	}
}

func TestGetValidateOptsCompatibility(t *testing.T) {
	tests := []struct {
		name string
		info *corev1.Authenticator_Status_Info_TOTP
		opts totp.ValidateOpts
	}{
		{
			name: "MissingInfo",
			opts: totp.ValidateOpts{Period: 30, Skew: 1, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1},
		},
		{
			name: "LegacyInfo",
			info: &corev1.Authenticator_Status_Info_TOTP{},
			opts: totp.ValidateOpts{Period: 30, Skew: 1, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1},
		},
		{
			name: "UnknownSettings",
			info: &corev1.Authenticator_Status_Info_TOTP{Digits: 7, Algorithm: 99},
			opts: totp.ValidateOpts{Period: 30, Skew: 1, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1},
		},
		{
			name: "CustomSettings",
			info: &corev1.Authenticator_Status_Info_TOTP{PeriodSeconds: 60, Digits: 8, Algorithm: corev1.Authenticator_Status_Info_TOTP_SHA256},
			opts: totp.ValidateOpts{Period: 60, Skew: 1, Digits: otp.DigitsEight, Algorithm: otp.AlgorithmSHA256},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.opts, getValidateOpts(tt.info))
		})
	}
}

func TestValidateAndGetAcceptedTimeStepRepeatedCode(t *testing.T) {
	secret := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	opts := getValidateOpts(nil)
	for _, step := range []int64{910737, 910738} {
		code, err := totp.GenerateCodeCustom(secret, time.Unix(step*30, 0), opts)
		require.Nil(t, err)
		assert.Equal(t, "911617", code)
	}

	step, valid, err := validateAndGetAcceptedTimeStep("911617", secret, time.Unix(910737*30, 0), opts)
	assert.Nil(t, err)
	assert.True(t, valid)
	assert.Equal(t, uint64(910738), step)
}

func TestTOTPFinishRejectedCodePreservesState(t *testing.T) {
	ctx := context.Background()
	tst, err := tests.Initialize(nil)
	require.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})

	secret := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	enc, err := authenticators.EncryptData(ctx, tst.C.OcteliumC, []byte(secret))
	require.Nil(t, err)
	now := time.Now()
	info := &corev1.Authenticator_Status_Info_TOTP{
		SharedSecret:         enc,
		PeriodSeconds:        3600,
		Digits:               8,
		Algorithm:            corev1.Authenticator_Status_Info_TOTP_SHA256,
		LastAcceptedTimeStep: uint64(now.Unix()/3600) + 1,
		LastAcceptedAt:       pbutils.Timestamp(now.Add(-time.Hour)),
	}
	fctr, err := NewFactor(ctx, &authenticators.Opts{
		OcteliumC: tst.C.OcteliumC,
		Authenticator: &corev1.Authenticator{
			Status: &corev1.Authenticator_Status{
				Info: &corev1.Authenticator_Status_Info{
					Type: &corev1.Authenticator_Status_Info_Totp{Totp: info},
				},
			},
		},
	})
	require.Nil(t, err)
	before := pbutils.Clone(info).(*corev1.Authenticator_Status_Info_TOTP)
	currentCode, err := totp.GenerateCodeCustom(secret, now, getValidateOpts(info))
	require.Nil(t, err)
	futureCode, err := totp.GenerateCodeCustom(secret, now.Add(time.Hour), getValidateOpts(info))
	require.Nil(t, err)

	for _, code := range []string{"", "invalid", currentCode, futureCode} {
		t.Run(fmt.Sprintf("Code%q", code), func(t *testing.T) {
			resp, err := fctr.Finish(ctx, &authenticators.FinishReq{
				Resp: &authv1.AuthenticateWithAuthenticatorRequest{
					ChallengeResponse: &authv1.ChallengeResponse{
						Type: &authv1.ChallengeResponse_Totp{
							Totp: &authv1.ChallengeResponse_TOTP{Response: code},
						},
					},
				},
			})
			assert.Nil(t, resp)
			assert.True(t, authenticators.IsErrInvalidAuth(err))
			assert.True(t, pbutils.IsEqual(before, info))
		})
	}
}
