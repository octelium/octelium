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

package authncontroller

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/apis/rsc/rcorev1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/common/octeliumc"
	"github.com/octelium/octelium/cluster/common/tests"
	"github.com/octelium/octelium/pkg/apiutils/umetav1"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/octelium/octelium/pkg/grpcerr"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	"github.com/stretchr/testify/assert"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestOnDelete(t *testing.T) {

	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err, "%+v", err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	fakeC := tst.C

	c := NewController(fakeC.OcteliumC)

	usr, err := fakeC.OcteliumC.CoreC().CreateUser(ctx, tests.GenUser(nil))
	assert.Nil(t, err, "%+v", err)

	dev, err := fakeC.OcteliumC.CoreC().CreateDevice(ctx, &corev1.Device{
		Metadata: &metav1.Metadata{
			Name: utilrand.GetRandomStringCanonical(8),
		},
		Spec: &corev1.Device_Spec{
			State: corev1.Device_Spec_ACTIVE,
		},
		Status: &corev1.Device_Status{
			UserRef:  umetav1.GetObjectReference(usr),
			OsType:   corev1.Device_Status_LINUX,
			Hostname: utilrand.GetRandomStringLowercase(10),
			Id:       utilrand.GetRandomStringCanonical(12),
		},
	})
	assert.Nil(t, err, "%+v", err)

	createAuthenticator := func() *corev1.Authenticator {
		authn, err := fakeC.OcteliumC.CoreC().CreateAuthenticator(ctx, &corev1.Authenticator{
			Metadata: &metav1.Metadata{
				Name: utilrand.GetRandomStringCanonical(8),
			},
			Spec: &corev1.Authenticator_Spec{
				State: corev1.Authenticator_Spec_ACTIVE,
			},
			Status: &corev1.Authenticator_Status{
				UserRef:      umetav1.GetObjectReference(usr),
				DeviceRef:    umetav1.GetObjectReference(dev),
				Type:         corev1.Authenticator_Status_TPM,
				IsRegistered: true,
			},
		})
		assert.Nil(t, err, "%+v", err)
		return authn
	}

	createSession := func(authn *corev1.Authenticator) *corev1.Session {
		sess := &corev1.Session{
			Metadata: &metav1.Metadata{
				Name: utilrand.GetRandomStringCanonical(8),
			},
			Spec: &corev1.Session_Spec{
				State:     corev1.Session_Spec_ACTIVE,
				ExpiresAt: pbutils.Timestamp(time.Now().Add(time.Hour)),
			},
			Status: &corev1.Session_Status{
				UserRef:   umetav1.GetObjectReference(usr),
				DeviceRef: umetav1.GetObjectReference(dev),
				Type:      corev1.Session_Status_CLIENT,
			},
		}
		if authn != nil {
			sess.Status.RequiredAuthenticatorRef = umetav1.GetObjectReference(authn)
		}

		sess, err := fakeC.OcteliumC.CoreC().CreateSession(ctx, sess)
		assert.Nil(t, err, "%+v", err)
		return sess
	}

	authn := createAuthenticator()

	sess1 := createSession(authn)
	sess2 := createSession(authn)
	sessOther := createSession(createAuthenticator())
	sessUnbound := createSession(nil)

	_, err = fakeC.OcteliumC.CoreC().DeleteAuthenticator(ctx, &rmetav1.DeleteOptions{Uid: authn.Metadata.Uid})
	assert.Nil(t, err, "%+v", err)

	err = c.OnDelete(ctx, authn)
	assert.Nil(t, err, "%+v", err)

	for _, sess := range []*corev1.Session{sess1, sess2} {
		_, err := fakeC.OcteliumC.CoreC().GetSession(ctx, &rmetav1.GetOptions{Uid: sess.Metadata.Uid})
		assert.NotNil(t, err)
		assert.True(t, grpcerr.IsNotFound(err))
	}

	for _, sess := range []*corev1.Session{sessOther, sessUnbound} {
		res, err := fakeC.OcteliumC.CoreC().GetSession(ctx, &rmetav1.GetOptions{Uid: sess.Metadata.Uid})
		assert.Nil(t, err, "%+v", err)
		assert.True(t, pbutils.IsEqual(sess, res))
	}

	_, err = fakeC.OcteliumC.CoreC().GetDevice(ctx, &rmetav1.GetOptions{Uid: dev.Metadata.Uid})
	assert.Nil(t, err, "%+v", err)

	err = c.OnDelete(ctx, authn)
	assert.Nil(t, err, "%+v", err)
}

func TestOnAddOnUpdateNoop(t *testing.T) {
	ctx := context.Background()
	c := NewController(&fakeOcteliumC{coreC: &fakeCoreC{}})

	authn := &corev1.Authenticator{
		Metadata: &metav1.Metadata{
			Name: utilrand.GetRandomStringCanonical(8),
		},
		Spec:   &corev1.Authenticator_Spec{},
		Status: &corev1.Authenticator_Status{},
	}

	assert.Nil(t, c.OnAdd(ctx, authn))
	assert.Nil(t, c.OnUpdate(ctx, authn, authn))
}

type fakeOcteliumC struct {
	octeliumc.ClientInterface
	coreC rcorev1.ResourceServiceClient
}

func (c *fakeOcteliumC) CoreC() rcorev1.ResourceServiceClient {
	return c.coreC
}

type fakeCoreC struct {
	rcorev1.ResourceServiceClient
	listErr    error
	deleteErrs map[string]error
	deleted    []string
}

func (c *fakeCoreC) ListSession(ctx context.Context,
	in *rmetav1.ListOptions, opts ...grpc.CallOption) (*corev1.SessionList, error) {
	if c.listErr != nil {
		return nil, c.listErr
	}

	return &corev1.SessionList{
		Items: []*corev1.Session{
			{Metadata: &metav1.Metadata{Uid: "sess-1"}},
			{Metadata: &metav1.Metadata{Uid: "sess-2"}},
			{Metadata: &metav1.Metadata{Uid: "sess-3"}},
		},
	}, nil
}

func (c *fakeCoreC) DeleteSession(ctx context.Context,
	in *rmetav1.DeleteOptions, opts ...grpc.CallOption) (*rmetav1.OperationResult, error) {
	if err := c.deleteErrs[in.Uid]; err != nil {
		return nil, err
	}

	c.deleted = append(c.deleted, in.Uid)
	return &rmetav1.OperationResult{}, nil
}

func TestOnDeleteErrors(t *testing.T) {
	ctx := context.Background()
	authn := &corev1.Authenticator{Metadata: &metav1.Metadata{Uid: "authn-uid"}}

	{
		errTst := errors.New("could not list Sessions")
		c := NewController(&fakeOcteliumC{coreC: &fakeCoreC{listErr: errTst}})
		assert.ErrorIs(t, c.OnDelete(ctx, authn), errTst)
	}

	{
		errTst := errors.New("could not delete Session")
		coreC := &fakeCoreC{
			deleteErrs: map[string]error{
				"sess-1": errTst,
				"sess-2": status.Error(codes.NotFound, "not found"),
			},
		}
		c := NewController(&fakeOcteliumC{coreC: coreC})
		assert.ErrorIs(t, c.OnDelete(ctx, authn), errTst)
		assert.Equal(t, []string{"sess-3"}, coreC.deleted)
	}

	{
		coreC := &fakeCoreC{
			deleteErrs: map[string]error{
				"sess-2": status.Error(codes.NotFound, "not found"),
			},
		}
		c := NewController(&fakeOcteliumC{coreC: coreC})
		assert.Nil(t, c.OnDelete(ctx, authn))
		assert.Equal(t, []string{"sess-1", "sess-3"}, coreC.deleted)
	}
}
