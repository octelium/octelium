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

package rscserver

import (
	"context"
	"database/sql"
	"encoding/binary"
	"io"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/asaskevich/govalidator"
	"github.com/octelium/octelium/apis/rsc/rcachev1"
	"github.com/octelium/octelium/apis/rsc/rcorev1"
	"github.com/octelium/octelium/cluster/common/redisutils"
	"github.com/octelium/octelium/cluster/common/vutils"
	"github.com/octelium/octelium/pkg/apiutils/ucorev1"
	"github.com/octelium/octelium/pkg/apiutils/umetav1"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/octelium/octelium/pkg/grpcerr"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
	"net"

	"fmt"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"

	"os"

	"github.com/octelium/octelium/pkg/utils/ldflags"
	"github.com/octelium/octelium/pkg/utils/utilrand"

	"github.com/octelium/octelium/cluster/common/postgresutils"
)

type T struct {
	dbName string
}

func initTest() (*T, error) {
	zapCfg := zap.Config{
		Level:            zap.NewAtomicLevelAt(zap.DebugLevel),
		Development:      true,
		Encoding:         "console",
		EncoderConfig:    zap.NewDevelopmentEncoderConfig(),
		OutputPaths:      []string{"stderr"},
		ErrorOutputPaths: []string{"stderr"},
	}

	logger, err := zapCfg.Build()
	if err != nil {
		return nil, err
	}

	zap.ReplaceGlobals(logger)

	dbName := fmt.Sprintf("octelium%s", utilrand.GetRandomStringLowercase(6))

	os.Setenv("OCTELIUM_POSTGRES_NOSSL", "true")

	os.Setenv("OCTELIUM_POSTGRES_HOST", "localhost")
	os.Setenv("OCTELIUM_POSTGRES_USERNAME", "postgres")
	os.Setenv("OCTELIUM_POSTGRES_PASSWORD", "postgres")
	os.Setenv("OCTELIUM_TEST_RSCSERVER_PORT", fmt.Sprintf("%d", utilrand.GetRandomRangeMath(20000, 60000)))

	ldflags.PrivateRegistry = "false"
	ldflags.Mode = "production"
	ldflags.TestMode = "true"

	db, err := postgresutils.NewDBWithNODB()
	if err != nil {
		return nil, err
	}

	defer db.Close()

	// ctx := context.Background()
	// c := newFakeClient()

	if _, err := db.Exec(fmt.Sprintf("CREATE DATABASE %s;", dbName)); err != nil {
		return nil, err
	}

	os.Setenv("OCTELIUM_POSTGRES_DATABASE", dbName)

	/*
		octeliumC, err := octeliumc.NewClient(ctx)
		if err != nil {
			return nil, err
		}
	*/

	// c.OcteliumC = octeliumC

	return &T{
		// C:      c,
		dbName: dbName,
	}, nil

}

func (t *T) Destroy() error {

	db, err := postgresutils.NewDB()
	if err != nil {
		return err
	}

	if _, err := db.Exec(fmt.Sprintf("DROP DATABASE IF EXISTS %s;", t.dbName)); err != nil {
		return err
	}

	return nil
}

func newTestResource(kind string) umetav1.ResourceObjectI {

	switch kind {
	case ucorev1.KindUser:
		return &corev1.User{
			Metadata: &metav1.Metadata{},
			Spec:     &corev1.User_Spec{},
			Status:   &corev1.User_Status{},
		}
	case ucorev1.KindGroup:
		return &corev1.Group{
			Metadata: &metav1.Metadata{},
			Spec:     &corev1.Group_Spec{},
			Status:   &corev1.Group_Status{},
		}
	case ucorev1.KindNamespace:
		return &corev1.Namespace{
			Metadata: &metav1.Metadata{},
			Spec:     &corev1.Namespace_Spec{},
			Status:   &corev1.Namespace_Status{},
		}
	case ucorev1.KindService:
		return &corev1.Service{
			Metadata: &metav1.Metadata{},
			Spec:     &corev1.Service_Spec{},
			Status:   &corev1.Service_Status{},
		}

	case ucorev1.KindCredential:
		return &corev1.Credential{
			Metadata: &metav1.Metadata{},
			Spec:     &corev1.Credential_Spec{},
			Status:   &corev1.Credential_Status{},
		}
	case ucorev1.KindDevice:
		return &corev1.Device{
			Metadata: &metav1.Metadata{},
			Spec:     &corev1.Device_Spec{},
			Status:   &corev1.Device_Status{},
		}
	case ucorev1.KindSession:
		return &corev1.Session{
			Metadata: &metav1.Metadata{},
			Spec:     &corev1.Session_Spec{},
			Status:   &corev1.Session_Status{},
		}
	case ucorev1.KindPolicy:
		return &corev1.Policy{
			Metadata: &metav1.Metadata{},
			Spec:     &corev1.Policy_Spec{},
			Status:   &corev1.Policy_Status{},
		}
	case ucorev1.KindSecret:
		return &corev1.Secret{
			Metadata: &metav1.Metadata{},
			Spec:     &corev1.Secret_Spec{},
			Status:   &corev1.Secret_Status{},
			Data:     &corev1.Secret_Data{},
		}
	default:
		panic("Unknown resource type")
	}

}

func TestCommon(t *testing.T) {

	tst, err := initTest()
	assert.Nil(t, err)

	ctx := context.Background()

	srv, err := NewServer(ctx, nil)
	assert.Nil(t, err)

	t.Cleanup(func() {
		tst.Destroy()
	})

	kinds := []string{
		ucorev1.KindUser,
		ucorev1.KindGroup,
		ucorev1.KindNamespace,
		ucorev1.KindService,
		ucorev1.KindSession,
		ucorev1.KindDevice,
		ucorev1.KindCredential,
		ucorev1.KindSecret,
		ucorev1.KindPolicy,
	}

	t.Run("default", func(t *testing.T) {

		api := "core"
		version := "v1"

		for _, kind := range kinds {
			obj := newTestResource(kind)
			md := obj.GetMetadata()
			md.Name = utilrand.GetRandomStringLowercase(8)
			rscOut, err := srv.doCreate(ctx, obj, api, version, kind)
			assert.Nil(t, err)
			assert.True(t, rscOut.GetMetadata().CreatedAt.IsValid())
			assert.True(t, rscOut.GetMetadata().CreatedAt.AsTime().Before(time.Now()))
			assert.True(t, govalidator.IsUUIDv4(rscOut.GetMetadata().Uid))
			assert.True(t, len(rscOut.GetMetadata().ResourceVersion) > 0)

			rscGet, err := srv.doGet(ctx,
				&rmetav1.GetOptions{Name: md.Name}, api, version, kind)
			assert.Nil(t, err)
			assert.True(t, proto.Equal(rscGet, rscOut))

			rscGet, err = srv.doGet(ctx, &rmetav1.GetOptions{Uid: rscOut.GetMetadata().Uid}, api, version, kind)
			assert.Nil(t, err)
			assert.True(t, proto.Equal(rscGet, rscOut))

			rscGet, _, err = srv.doUpdate(ctx, rscGet, api, version, kind)
			assert.Nil(t, err)
			assert.True(t, proto.Equal(rscGet, rscOut))

			rscGet, err = srv.doGet(ctx, &rmetav1.GetOptions{Uid: rscOut.GetMetadata().Uid}, api, version, kind)
			assert.Nil(t, err)
			assert.True(t, proto.Equal(rscGet, rscOut))

			rscGet.GetMetadata().Labels = map[string]string{
				"key1": "val1",
			}

			rscUpdate, _, err := srv.doUpdate(ctx, rscGet, api, version, kind)
			assert.Nil(t, err)
			assert.False(t, proto.Equal(rscUpdate, rscOut))

			rscGet, err = srv.doGet(ctx, &rmetav1.GetOptions{Uid: rscOut.GetMetadata().Uid}, api, version, kind)
			assert.Nil(t, err)
			assert.True(t, proto.Equal(rscGet, rscUpdate))

			_, err = srv.doDelete(ctx, &rmetav1.DeleteOptions{Name: md.Name},
				api, version, kind)
			assert.Nil(t, err)

			_, err = srv.doGet(ctx, &rmetav1.GetOptions{Name: md.Name}, api, version, kind)
			assert.NotNil(t, err)
			assert.True(t, grpcerr.IsNotFound(err))

			_, err = srv.doGet(ctx, &rmetav1.GetOptions{Uid: rscOut.GetMetadata().Uid}, api, version, kind)
			assert.NotNil(t, err)
			assert.True(t, grpcerr.IsNotFound(err))
		}

		for _, kind := range kinds {
			obj := newTestResource(kind)
			md := obj.GetMetadata()
			md.Name = utilrand.GetRandomStringLowercase(8)
			rscOut, err := srv.doCreate(ctx, obj, api, version, kind)
			assert.Nil(t, err)

			rscGet, err := srv.doGet(ctx,
				&rmetav1.GetOptions{Name: md.Name}, api, version, kind)
			assert.Nil(t, err)
			assert.True(t, proto.Equal(rscGet, rscOut))

			rscGet, err = srv.doGet(ctx, &rmetav1.GetOptions{Uid: rscOut.GetMetadata().Uid}, api, version, kind)
			assert.Nil(t, err)
			assert.True(t, proto.Equal(rscGet, rscOut))

			_, err = srv.doDelete(ctx, &rmetav1.DeleteOptions{Uid: rscOut.GetMetadata().Uid}, api, version, kind)
			assert.Nil(t, err)

			_, err = srv.doGet(ctx, &rmetav1.GetOptions{Name: md.Name}, api, version, kind)
			assert.NotNil(t, err)
			assert.True(t, grpcerr.IsNotFound(err))

			_, err = srv.doGet(ctx, &rmetav1.GetOptions{Uid: rscOut.GetMetadata().Uid}, api, version, kind)
			assert.NotNil(t, err)
			assert.True(t, grpcerr.IsNotFound(err))
		}
	})

	t.Run("list", func(t *testing.T) {

		api := "core"
		version := "v1"

		kind := ucorev1.KindService

		n := utilrand.GetRandomRangeMath(100, 500)

		for i := 0; i < n; i++ {
			obj := newTestResource(kind)
			md := obj.GetMetadata()
			md.Name = utilrand.GetRandomStringLowercase(8)
			_, err := srv.doCreate(ctx, obj, api, version, kind)
			assert.Nil(t, err)
		}

		for i := 0; i < 500; i++ {
			otherKind := kinds[utilrand.GetRandomRangeMath(0, len(kinds)-1)]
			if otherKind == ucorev1.KindService {
				continue
			}
			obj := newTestResource(otherKind)
			md := obj.GetMetadata()
			md.Name = utilrand.GetRandomStringLowercase(8)
			_, err := srv.doCreate(ctx, obj, api, version, otherKind)
			assert.Nil(t, err)
		}

		lst, _, err := srv.doList(ctx, &rmetav1.ListOptions{}, api, version, kind)
		assert.Nil(t, err)

		assert.Equal(t, n, len(lst))

	})

	t.Run("secret", func(t *testing.T) {

		api := "core"
		version := "v1"

		{

			sec := &corev1.Secret{
				ApiVersion: ucorev1.APIVersion,
				Kind:       ucorev1.KindSecret,
				Metadata: &metav1.Metadata{
					Name: utilrand.GetRandomStringCanonical(8),
				},
				Spec:   &corev1.Secret_Spec{},
				Status: &corev1.Secret_Status{},
				Data: &corev1.Secret_Data{
					Type: &corev1.Secret_Data_Value{
						Value: utilrand.GetRandomString(32),
					},
				},
			}

			rscOut, err := srv.doCreate(ctx, sec, api, version, ucorev1.KindSecret)
			assert.Nil(t, err)

			assert.True(t, pbutils.IsEqual(rscOut.(*corev1.Secret).Data, sec.Data))
		}

	})

}

func TestPaginate(t *testing.T) {

	tst, err := initTest()
	assert.Nil(t, err)

	ctx := context.Background()

	srv, err := NewServer(ctx, nil)
	assert.Nil(t, err)

	t.Cleanup(func() {
		tst.Destroy()
	})

	kinds := []string{
		ucorev1.KindUser,
		ucorev1.KindGroup,
		ucorev1.KindNamespace,
		ucorev1.KindService,
		ucorev1.KindSession,
		ucorev1.KindDevice,
		ucorev1.KindCredential,
		ucorev1.KindSecret,
		ucorev1.KindPolicy,
	}

	api := "core"
	version := "v1"

	kind := ucorev1.KindService

	n := utilrand.GetRandomRangeMath(1000, 5000)

	for i := 0; i < n; i++ {
		obj := newTestResource(kind)
		md := obj.GetMetadata()
		md.Name = utilrand.GetRandomStringLowercase(8)
		_, err := srv.doCreate(ctx, obj, api, version, kind)
		assert.Nil(t, err)
	}

	for i := 0; i < 500; i++ {
		otherKind := kinds[utilrand.GetRandomRangeMath(0, len(kinds)-1)]
		if otherKind == ucorev1.KindService {
			continue
		}
		obj := newTestResource(otherKind)
		md := obj.GetMetadata()
		md.Name = utilrand.GetRandomStringLowercase(8)
		_, err := srv.doCreate(ctx, obj, api, version, otherKind)
		assert.Nil(t, err)
	}

	{

		itemsPerPage := 200

		pages := n / itemsPerPage

		for i := 0; i < pages; i++ {
			lst, lstMeta, err := srv.doList(ctx, &rmetav1.ListOptions{
				Paginate:     true,
				ItemsPerPage: uint32(itemsPerPage),
				Page:         uint32(i),
			}, api, version, kind)

			if n%itemsPerPage == 0 && i <= pages {
				assert.Nil(t, err)
			} else if i <= (pages + 1) {
				assert.Nil(t, err)
			} else {
				assert.NotNil(t, err)
				continue
			}
			assert.Nil(t, err)

			if n%itemsPerPage == 0 {
				assert.Equal(t, itemsPerPage, len(lst))
				assert.Equal(t, n, int(lstMeta.TotalCount))
				assert.Equal(t, i != pages-1, lstMeta.HasMore)
			} else {
				assert.Equal(t, itemsPerPage, len(lst))
				assert.Equal(t, n, int(lstMeta.TotalCount))
				assert.Equal(t, true, lstMeta.HasMore)
			}

		}

		if n%itemsPerPage != 0 {
			lst, lstMeta, err := srv.doList(ctx, &rmetav1.ListOptions{
				Paginate:     true,
				ItemsPerPage: uint32(itemsPerPage),
				Page:         uint32(pages),
			}, api, version, kind)
			assert.Nil(t, err)
			assert.Equal(t, n%itemsPerPage, len(lst))
			assert.Equal(t, n, int(lstMeta.TotalCount))
			assert.Equal(t, false, lstMeta.HasMore)
		}

		{
			_, _, err := srv.doList(ctx, &rmetav1.ListOptions{
				Paginate:     true,
				ItemsPerPage: uint32(itemsPerPage),
				Page:         uint32(pages + 4),
			}, api, version, kind)
			assert.NotNil(t, err)
			assert.True(t, grpcerr.IsNotFound(err))
		}

	}

}

func TestOrder(t *testing.T) {

	tst, err := initTest()
	assert.Nil(t, err)

	ctx := context.Background()

	srv, err := NewServer(ctx, nil)
	assert.Nil(t, err)

	t.Cleanup(func() {
		tst.Destroy()
	})

	{
		n := utilrand.GetRandomRangeMath(100, 200)

		var objList []umetav1.ResourceObjectI
		for i := 0; i < n; i++ {
			obj := newTestResource(ucorev1.KindUser)
			md := obj.GetMetadata()
			md.Name = utilrand.GetRandomStringLowercase(8)
			obj, err := srv.doCreate(ctx, obj, "core", "v1", ucorev1.KindUser)
			assert.Nil(t, err)

			objList = append(objList, obj)
		}

		lst, respMeta, err := srv.doList(ctx, &rmetav1.ListOptions{
			OrderBy: []*rmetav1.ListOptions_OrderBy{
				{
					Type: rmetav1.ListOptions_OrderBy_TYPE_CREATED_AT,
					Mode: rmetav1.ListOptions_OrderBy_MODE_DESC,
				},
			},
		}, "core", "v1", ucorev1.KindUser)
		assert.Nil(t, err)
		assert.Equal(t, len(objList), len(lst))
		assert.Equal(t, int(respMeta.TotalCount), len(lst))

		for i := 0; i < n; i++ {
			assert.Equal(t, objList[n-i-1].GetMetadata().Uid, lst[i].GetMetadata().Uid)
		}
	}
}

func TestOrderName(t *testing.T) {

	tst, err := initTest()
	assert.Nil(t, err)

	ctx := context.Background()

	srv, err := NewServer(ctx, nil)
	assert.Nil(t, err)

	t.Cleanup(func() {
		tst.Destroy()
	})

	n := utilrand.GetRandomRangeMath(100, 200)

	var objList []umetav1.ResourceObjectI
	for i := 0; i < n; i++ {
		obj := newTestResource(ucorev1.KindUser)
		md := obj.GetMetadata()
		md.Name = utilrand.GetRandomStringLowercase(8)
		obj, err := srv.doCreate(ctx, obj, "core", "v1", ucorev1.KindUser)
		assert.Nil(t, err)

		objList = append(objList, obj)
	}

	{
		lst, respMeta, err := srv.doList(ctx, &rmetav1.ListOptions{
			OrderBy: []*rmetav1.ListOptions_OrderBy{
				{
					Type: rmetav1.ListOptions_OrderBy_TYPE_NAME,
					Mode: rmetav1.ListOptions_OrderBy_MODE_ASC,
				},
			},
		}, "core", "v1", ucorev1.KindUser)
		assert.Nil(t, err)
		assert.Equal(t, len(objList), len(lst))
		assert.Equal(t, int(respMeta.TotalCount), len(lst))

		var names []string
		for _, itm := range lst {
			names = append(names, itm.GetMetadata().Name)
		}

		assert.True(t, slices.IsSorted(names))
	}

	{
		lst, respMeta, err := srv.doList(ctx, &rmetav1.ListOptions{
			OrderBy: []*rmetav1.ListOptions_OrderBy{
				{
					Type: rmetav1.ListOptions_OrderBy_TYPE_NAME,
					Mode: rmetav1.ListOptions_OrderBy_MODE_DESC,
				},
			},
		}, "core", "v1", ucorev1.KindUser)
		assert.Nil(t, err)
		assert.Equal(t, len(objList), len(lst))
		assert.Equal(t, int(respMeta.TotalCount), len(lst))

		slices.Reverse(lst)
		var names []string
		for _, itm := range lst {
			names = append(names, itm.GetMetadata().Name)
		}

		assert.True(t, slices.IsSorted(names))
	}
}

func TestRgx(t *testing.T) {
	assert.True(t, rgxName.MatchString("sys:abc"))
	assert.True(t, rgxName.MatchString(utilrand.GetRandomStringCanonical(3)))
	assert.True(t, rgxName.MatchString(utilrand.GetRandomStringCanonical(32)))

	assert.False(t, rgxName.MatchString(utilrand.GetRandomStringCanonical(1)))
	assert.False(t, rgxName.MatchString(utilrand.GetRandomStringCanonical(129)))
	assert.False(t, rgxName.MatchString(utilrand.GetRandomStringCanonical(500)))
}

func TestNameKind(t *testing.T) {

	tst, err := initTest()
	assert.Nil(t, err)

	ctx := context.Background()

	srv, err := NewServer(ctx, nil)
	assert.Nil(t, err)

	t.Cleanup(func() {
		tst.Destroy()
	})

	name := utilrand.GetRandomStringLowercase(8)
	{
		obj := newTestResource(ucorev1.KindUser)
		md := obj.GetMetadata()
		md.Name = name
		obj, err := srv.doCreate(ctx, obj, "core", "v1", ucorev1.KindUser)
		assert.Nil(t, err)
	}
	{
		obj := newTestResource(ucorev1.KindUser)
		md := obj.GetMetadata()
		md.Name = name
		obj, err := srv.doCreate(ctx, obj, "core", "v1", ucorev1.KindUser)
		assert.NotNil(t, err)
		assert.True(t, grpcerr.AlreadyExists(err))
	}
	{
		obj := newTestResource(ucorev1.KindUser)
		md := obj.GetMetadata()
		md.Name = name
		obj, err := srv.doCreate(ctx, obj, "core", "v2", ucorev1.KindUser)
		assert.Nil(t, err)
	}
	{
		obj := newTestResource(ucorev1.KindGroup)
		md := obj.GetMetadata()
		md.Name = name
		obj, err := srv.doCreate(ctx, obj, "core", "v1", ucorev1.KindGroup)
		assert.Nil(t, err)
	}
}

func TestCheckName(t *testing.T) {

	tst, err := initTest()
	assert.Nil(t, err)

	t.Cleanup(func() {
		tst.Destroy()
	})

	invalids := []string{
		"",
		"a",
		"Abcd",
		"a.b",
		"a.b.c",
		"abc.def.abc.def.abc.def.abc.def",
		"abc.",
		"abc_",
		"abc-",
		"abc^",
		".abc",
		"_abc",
		utilrand.GetRandomStringCanonical(55),
		utilrand.GetRandomStringCanonical(100),
		utilrand.GetRandomStringCanonical(150),
		utilrand.GetRandomStringCanonical(1500),
	}

	for _, invalid := range invalids {
		err := checkName(invalid)
		assert.NotNil(t, err, "%s %+v", invalid, err)
	}

	valids := []string{
		"ab",
		"abc",
		"abc.def",
		"abc.def.abc",
		"abc.def.abc.def",
		"abc.def.abc.def.abc",
		utilrand.GetRandomStringCanonical(5),
		utilrand.GetRandomStringCanonical(36),
	}

	for _, valid := range valids {
		err := checkName(valid)
		assert.Nil(t, err)
	}
}

func TestFilter(t *testing.T) {

	tst, err := initTest()
	assert.Nil(t, err)

	ctx := context.Background()

	srv, err := NewServer(ctx, nil)
	assert.Nil(t, err)

	t.Cleanup(func() {
		tst.Destroy()
	})

	{

		usr := newTestResource(ucorev1.KindUser).(*corev1.User)
		md := usr.GetMetadata()
		md.Name = utilrand.GetRandomStringLowercase(8)
		usrT, err := srv.doCreate(ctx, usr, "core", "v1", ucorev1.KindUser)
		assert.Nil(t, err)

		{
			usr := newTestResource(ucorev1.KindUser).(*corev1.User)
			md := usr.GetMetadata()
			md.Name = utilrand.GetRandomStringLowercase(8)
			_, err := srv.doCreate(ctx, usr, "core", "v1", ucorev1.KindUser)
			assert.Nil(t, err)
		}

		dev := newTestResource(ucorev1.KindDevice).(*corev1.Device)
		md = dev.GetMetadata()
		md.Name = utilrand.GetRandomStringLowercase(8)

		dev.Status.UserRef = umetav1.GetObjectReference(usrT)
		devT, err := srv.doCreate(ctx, dev, "core", "v1", ucorev1.KindDevice)
		assert.Nil(t, err)

		lst, _, err := srv.doList(ctx, &rmetav1.ListOptions{
			Filters: []*rmetav1.ListOptions_Filter{
				{
					Field: "status.userRef.uid",
					Op:    rmetav1.ListOptions_Filter_OP_EQ,
					Value: &structpb.Value{
						Kind: &structpb.Value_StringValue{
							StringValue: usrT.GetMetadata().Uid,
						},
					},
				},
			},
		}, "core", "v1", ucorev1.KindDevice)
		assert.Nil(t, err, "%+v", err)
		assert.Equal(t, 1, len(lst))
		assert.Equal(t, lst[0].GetMetadata().Uid, devT.GetMetadata().Uid)
	}

	{
		req := &corev1.Service{
			Metadata: &metav1.Metadata{
				Name: fmt.Sprintf("%s.default", utilrand.GetRandomStringCanonical(8)),
			},
			Spec: &corev1.Service_Spec{
				IsTLS: true,
				Deployment: &corev1.Service_Spec_Deployment{
					Replicas: uint32(utilrand.GetRandomRangeMath(10, 1000)),
				},
			},
		}
		svc, err := srv.doCreate(ctx, req, "core", "v1", ucorev1.KindService)
		assert.Nil(t, err)

		req2 := &corev1.Service{
			Metadata: &metav1.Metadata{
				Name: fmt.Sprintf("%s.default", utilrand.GetRandomStringCanonical(8)),
			},
			Spec: &corev1.Service_Spec{
				IsTLS: false,
				Deployment: &corev1.Service_Spec_Deployment{
					Replicas: 0,
				},
			},
		}
		svc2, err := srv.doCreate(ctx, req2, "core", "v1", ucorev1.KindService)
		assert.Nil(t, err)

		{
			lst, _, err := srv.doList(ctx, &rmetav1.ListOptions{
				Filters: []*rmetav1.ListOptions_Filter{
					{
						Field: "spec.isTLS",
						Op:    rmetav1.ListOptions_Filter_OP_EQ,
						Value: &structpb.Value{
							Kind: &structpb.Value_BoolValue{
								BoolValue: true,
							},
						},
					},
				},
			}, "core", "v1", ucorev1.KindService)
			assert.Nil(t, err, "%+v", err)
			zap.L().Debug("lst", zap.Any("lst", lst))
			assert.Equal(t, 1, len(lst))
			assert.Equal(t, lst[0].GetMetadata().Uid, svc.GetMetadata().Uid)
		}

		{
			lst, _, err := srv.doList(ctx, &rmetav1.ListOptions{
				Filters: []*rmetav1.ListOptions_Filter{
					{
						Field: "spec.isTLS",
						Op:    rmetav1.ListOptions_Filter_OP_EQ,
						Value: &structpb.Value{
							Kind: &structpb.Value_BoolValue{
								BoolValue: false,
							},
						},
					},
				},
			}, "core", "v1", ucorev1.KindService)
			assert.Nil(t, err, "%+v", err)
			zap.L().Debug("lst", zap.Any("lst", lst))
			assert.Equal(t, 1, len(lst))
			assert.Equal(t, lst[0].GetMetadata().Uid, svc2.GetMetadata().Uid)
		}

		{
			lst, _, err := srv.doList(ctx, &rmetav1.ListOptions{
				Filters: []*rmetav1.ListOptions_Filter{
					{
						Field: "spec.deployment.replicas",
						Op:    rmetav1.ListOptions_Filter_OP_EQ,
						Value: &structpb.Value{
							Kind: &structpb.Value_NumberValue{
								NumberValue: float64(req.Spec.Deployment.Replicas),
							},
						},
					},
				},
			}, "core", "v1", ucorev1.KindService)
			assert.Nil(t, err, "%+v", err)
			zap.L().Debug("lst", zap.Any("lst", lst))
			assert.Equal(t, 1, len(lst))
			assert.Equal(t, lst[0].GetMetadata().Uid, svc.GetMetadata().Uid)
		}

		{
			lst, _, err := srv.doList(ctx, &rmetav1.ListOptions{
				Filters: []*rmetav1.ListOptions_Filter{
					{
						Field: "spec.deployment.replicas",
						Op:    rmetav1.ListOptions_Filter_OP_EQ,
						Value: &structpb.Value{
							Kind: &structpb.Value_NumberValue{
								NumberValue: 0,
							},
						},
					},
				},
			}, "core", "v1", ucorev1.KindService)
			assert.Nil(t, err, "%+v", err)
			zap.L().Debug("lst", zap.Any("lst", lst))
			assert.Equal(t, 1, len(lst))
			assert.Equal(t, lst[0].GetMetadata().Uid, svc2.GetMetadata().Uid)
		}
	}

	{
		req := &corev1.Service{
			Metadata: &metav1.Metadata{
				Name: fmt.Sprintf("%s.default", utilrand.GetRandomStringCanonical(8)),
			},
			Spec: &corev1.Service_Spec{
				Authorization: &corev1.Service_Spec_Authorization{
					Policies: []string{utilrand.GetRandomStringCanonical(8)},
				},
			},
		}
		svc, err := srv.doCreate(ctx, req, "core", "v1", ucorev1.KindService)
		assert.Nil(t, err)

		req2 := &corev1.Service{
			Metadata: &metav1.Metadata{
				Name: fmt.Sprintf("%s.default", utilrand.GetRandomStringCanonical(8)),
			},
			Spec: &corev1.Service_Spec{
				Authorization: &corev1.Service_Spec_Authorization{
					Policies: []string{utilrand.GetRandomStringCanonical(8)},
				},
			},
		}
		svc2, err := srv.doCreate(ctx, req2, "core", "v1", ucorev1.KindService)
		assert.Nil(t, err)

		{
			lst, _, err := srv.doList(ctx, &rmetav1.ListOptions{
				Filters: []*rmetav1.ListOptions_Filter{
					{
						Field: "spec.authorization.policies",
						Op:    rmetav1.ListOptions_Filter_OP_INCLUDES,
						Value: &structpb.Value{
							Kind: &structpb.Value_StringValue{
								StringValue: utilrand.GetRandomStringCanonical(8),
							},
						},
					},
				},
			}, "core", "v1", ucorev1.KindService)
			assert.Nil(t, err, "%+v", err)
			zap.L().Debug("lst", zap.Any("lst", lst))
			assert.Equal(t, 0, len(lst))
		}

		{
			lst, _, err := srv.doList(ctx, &rmetav1.ListOptions{
				Filters: []*rmetav1.ListOptions_Filter{
					{
						Field: "spec.authorization.policies",
						Op:    rmetav1.ListOptions_Filter_OP_INCLUDES,
						Value: &structpb.Value{
							Kind: &structpb.Value_StringValue{
								StringValue: req.Spec.Authorization.Policies[0],
							},
						},
					},
				},
			}, "core", "v1", ucorev1.KindService)
			assert.Nil(t, err, "%+v", err)
			zap.L().Debug("lst", zap.Any("lst", lst))
			assert.Equal(t, 1, len(lst))
			assert.Equal(t, lst[0].GetMetadata().Uid, svc.GetMetadata().Uid)
		}

		{
			lst, _, err := srv.doList(ctx, &rmetav1.ListOptions{
				Filters: []*rmetav1.ListOptions_Filter{
					{
						Field: "spec.authorization.policies",
						Op:    rmetav1.ListOptions_Filter_OP_INCLUDES,
						Value: &structpb.Value{
							Kind: &structpb.Value_StringValue{
								StringValue: req2.Spec.Authorization.Policies[0],
							},
						},
					},
				},
			}, "core", "v1", ucorev1.KindService)
			assert.Nil(t, err, "%+v", err)
			zap.L().Debug("lst", zap.Any("lst", lst))
			assert.Equal(t, 1, len(lst))
			assert.Equal(t, lst[0].GetMetadata().Uid, svc2.GetMetadata().Uid)
		}

	}
}

func TestDoListAfterID(t *testing.T) {

	tst, err := initTest()
	assert.Nil(t, err)

	ctx := context.Background()

	srv, err := NewServer(ctx, nil)
	assert.Nil(t, err)

	t.Cleanup(func() {
		tst.Destroy()
	})

	api := ucorev1.API
	version := ucorev1.Version
	kind := ucorev1.KindUser

	{
		itms, _, lastID, hasMore, err := srv.doListAfterID(ctx, api, version, kind, 0, 3)
		assert.Nil(t, err, "%+v", err)
		assert.Equal(t, 0, len(itms))
		assert.Equal(t, int64(0), lastID)
		assert.False(t, hasMore)
	}

	var uids []string

	for range 7 {
		obj := newTestResource(kind)
		obj.GetMetadata().Name = utilrand.GetRandomStringLowercase(8)
		out, err := srv.doCreate(ctx, obj, api, version, kind)
		assert.Nil(t, err)
		uids = append(uids, out.GetMetadata().Uid)
	}

	getUIDs := func(itms []umetav1.ResourceObjectI) []string {
		var ret []string
		for _, itm := range itms {
			ret = append(ret, itm.GetMetadata().Uid)
		}
		return ret
	}

	{
		itms, _, lastID, hasMore, err := srv.doListAfterID(ctx, api, version, kind, 0, 3)
		assert.Nil(t, err, "%+v", err)
		assert.Equal(t, uids[0:3], getUIDs(itms))
		assert.True(t, hasMore)
		assert.True(t, lastID > 0)

		_, err = srv.doDelete(ctx, &rmetav1.DeleteOptions{Uid: uids[0]}, api, version, kind)
		assert.Nil(t, err)

		itms, _, lastID, hasMore, err = srv.doListAfterID(ctx, api, version, kind, lastID, 3)
		assert.Nil(t, err, "%+v", err)
		assert.Equal(t, uids[3:6], getUIDs(itms))
		assert.True(t, hasMore)

		_, err = srv.doDelete(ctx, &rmetav1.DeleteOptions{Uid: uids[3]}, api, version, kind)
		assert.Nil(t, err)

		itms, _, lastID, hasMore, err = srv.doListAfterID(ctx, api, version, kind, lastID, 3)
		assert.Nil(t, err, "%+v", err)
		assert.Equal(t, uids[6:7], getUIDs(itms))
		assert.False(t, hasMore)

		itms, _, prevLastID, hasMore, err := srv.doListAfterID(ctx, api, version, kind, lastID, 3)
		assert.Nil(t, err, "%+v", err)
		assert.Equal(t, 0, len(itms))
		assert.Equal(t, lastID, prevLastID)
		assert.False(t, hasMore)
	}

	{
		itms, _, lastID, hasMore, err := srv.doListAfterID(ctx, api, version, kind, 0, 5)
		assert.Nil(t, err, "%+v", err)
		assert.Equal(t, []string{uids[1], uids[2], uids[4], uids[5], uids[6]}, getUIDs(itms))
		assert.True(t, hasMore)

		itms, _, _, hasMore, err = srv.doListAfterID(ctx, api, version, kind, lastID, 5)
		assert.Nil(t, err, "%+v", err)
		assert.Equal(t, 0, len(itms))
		assert.False(t, hasMore)
	}

	{
		itms, _, _, hasMore, err := srv.doListAfterID(ctx, api, version, ucorev1.KindGroup, 0, 100)
		assert.Nil(t, err, "%+v", err)
		assert.Equal(t, 0, len(itms))
		assert.False(t, hasMore)
	}
}

func TestUpdateConflict(t *testing.T) {

	tst, err := initTest()
	assert.Nil(t, err)

	ctx := context.Background()

	srv, err := NewServer(ctx, nil)
	assert.Nil(t, err)

	t.Cleanup(func() {
		tst.Destroy()
	})

	api := "core"
	version := "v1"
	kind := ucorev1.KindService

	newObj := func() umetav1.ResourceObjectI {
		obj := newTestResource(kind)
		obj.GetMetadata().Name = utilrand.GetRandomStringLowercase(8)
		ret, err := srv.doCreate(ctx, obj, api, version, kind)
		assert.Nil(t, err)
		return ret
	}

	getObj := func(uid string) umetav1.ResourceObjectI {
		ret, err := srv.doGet(ctx, &rmetav1.GetOptions{Uid: uid}, api, version, kind)
		assert.Nil(t, err)
		return ret
	}

	t.Run("stale", func(t *testing.T) {
		obj := newObj()
		uid := obj.GetMetadata().Uid

		first := getObj(uid)
		stale := getObj(uid)

		first.GetMetadata().Labels = map[string]string{"key": "first"}
		updated, _, err := srv.doUpdate(ctx, first, api, version, kind)
		assert.Nil(t, err)

		stale.GetMetadata().Labels = map[string]string{"key": "stale"}
		_, _, err = srv.doUpdate(ctx, stale, api, version, kind)
		assert.NotNil(t, err)
		assert.True(t, grpcerr.IsResourceChanged(err), "%+v", err)

		cur := getObj(uid)
		assert.True(t, proto.Equal(updated, cur))
		assert.Equal(t, "first", cur.GetMetadata().Labels["key"])
	})

	t.Run("concurrent", func(t *testing.T) {
		obj := newObj()
		uid := obj.GetMetadata().Uid

		racers := 32

		var objs []umetav1.ResourceObjectI
		for i := range racers {
			itm := getObj(uid)
			itm.GetMetadata().Labels = map[string]string{"racer": fmt.Sprintf("%d", i)}
			objs = append(objs, itm)
		}

		var wg sync.WaitGroup
		var mu sync.Mutex
		var winners []umetav1.ResourceObjectI
		var conflicts int

		start := make(chan struct{})
		for _, itm := range objs {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start

				ret, _, err := srv.doUpdate(ctx, itm, api, version, kind)

				mu.Lock()
				defer mu.Unlock()

				switch {
				case err == nil:
					winners = append(winners, ret)
				case grpcerr.IsResourceChanged(err):
					conflicts++
				default:
					t.Errorf("Unexpected error: %+v", err)
				}
			}()
		}

		close(start)
		wg.Wait()

		assert.Equal(t, 1, len(winners), "only one of the racing updates of the same version can win")
		assert.Equal(t, racers-1, conflicts)

		if len(winners) == 1 {
			cur := getObj(uid)
			assert.True(t, proto.Equal(winners[0], cur))
			assert.Equal(t, obj.GetMetadata().ResourceVersion, cur.GetMetadata().LastResourceVersion)
		}
	})

	t.Run("deleted", func(t *testing.T) {
		obj := newObj()
		uid := obj.GetMetadata().Uid

		itm := getObj(uid)

		_, err := srv.doDelete(ctx, &rmetav1.DeleteOptions{Uid: uid}, api, version, kind)
		assert.Nil(t, err)

		itm.GetMetadata().Labels = map[string]string{"key": "val"}
		_, _, err = srv.doUpdate(ctx, itm, api, version, kind)
		assert.NotNil(t, err)
		assert.True(t, grpcerr.IsNotFound(err), "%+v", err)

		err = srv.getUpdateConflictErr(ctx, itm, api, version, kind)
		assert.True(t, grpcerr.IsNotFound(err), "%+v", err)

		exists, err := srv.doExistsByUID(ctx, uid)
		assert.Nil(t, err)
		assert.False(t, exists)
	})

	t.Run("conflict-err", func(t *testing.T) {
		obj := newObj()

		err := srv.getUpdateConflictErr(ctx, obj, api, version, kind)
		assert.True(t, grpcerr.IsResourceChanged(err), "%+v", err)

		exists, err := srv.doExistsByUID(ctx, obj.GetMetadata().Uid)
		assert.Nil(t, err)
		assert.True(t, exists)
	})

	t.Run("stale-cache", func(t *testing.T) {
		obj := newObj()
		uid := obj.GetMetadata().Uid

		stale := getObj(uid)

		cur := getObj(uid)
		cur.GetMetadata().Labels = map[string]string{"key": "cur"}
		_, _, err := srv.doUpdate(ctx, cur, api, version, kind)
		assert.Nil(t, err)

		srv.doSetCache(ctx, stale, api, version, kind)
		_, found, err := srv.doGetCache(ctx, &rmetav1.GetOptions{Uid: uid}, api, version, kind)
		assert.Nil(t, err)
		assert.True(t, found)

		stale.GetMetadata().Labels = map[string]string{"key": "stale"}
		_, _, err = srv.doUpdate(ctx, stale, api, version, kind)
		assert.True(t, grpcerr.IsResourceChanged(err), "%+v", err)

		_, found, err = srv.doGetCache(ctx, &rmetav1.GetOptions{Uid: uid}, api, version, kind)
		assert.Nil(t, err)
		assert.False(t, found, "a conflict must drop the cached object so that the retry reads the store")

		_, found, err = srv.doGetCache(ctx, &rmetav1.GetOptions{Name: stale.GetMetadata().Name}, api, version, kind)
		assert.Nil(t, err)
		assert.False(t, found)

		srv.doSetCache(ctx, stale, api, version, kind)
		err = srv.getUpdateConflictErr(ctx, stale, api, version, kind)
		assert.True(t, grpcerr.IsResourceChanged(err), "%+v", err)

		_, found, err = srv.doGetCache(ctx, &rmetav1.GetOptions{Uid: uid}, api, version, kind)
		assert.Nil(t, err)
		assert.False(t, found)
	})

	t.Run("no-resource-version", func(t *testing.T) {
		obj := newObj()
		uid := obj.GetMetadata().Uid

		_, err := srv.db.ExecContext(ctx,
			`UPDATE octelium_resources SET resource = resource #- '{metadata,resourceVersion}' WHERE uid = $1`, uid)
		assert.Nil(t, err)

		itm := getObj(uid)
		assert.Equal(t, "", itm.GetMetadata().ResourceVersion)

		itm.GetMetadata().Labels = map[string]string{"key": "val"}
		updated, _, err := srv.doUpdate(ctx, itm, api, version, kind)
		assert.Nil(t, err, "%+v", err)
		assert.True(t, len(updated.GetMetadata().ResourceVersion) > 0)

		cur := getObj(uid)
		assert.True(t, proto.Equal(updated, cur))
	})
}

func newTestServer(t *testing.T, opts *Opts) *Server {
	t.Helper()
	for _, key := range []string{
		"OCTELIUM_POSTGRES_NOSSL", "OCTELIUM_POSTGRES_HOST", "OCTELIUM_POSTGRES_USERNAME",
		"OCTELIUM_POSTGRES_PASSWORD", "OCTELIUM_POSTGRES_DATABASE", "OCTELIUM_TEST_RSCSERVER_PORT",
	} {
		t.Setenv(key, os.Getenv(key))
	}
	privateRegistry, mode, testMode := ldflags.PrivateRegistry, ldflags.Mode, ldflags.TestMode
	t.Cleanup(func() {
		ldflags.PrivateRegistry, ldflags.Mode, ldflags.TestMode = privateRegistry, mode, testMode
	})
	tst, err := initTest()
	require.Nil(t, err)
	t.Cleanup(func() {
		db, err := postgresutils.NewDBWithNODB()
		if !assert.Nil(t, err) {
			return
		}
		defer db.Close()
		_, err = db.Exec(fmt.Sprintf("DROP DATABASE IF EXISTS %s WITH (FORCE)", tst.dbName))
		assert.Nil(t, err)
	})
	srv, err := NewServer(t.Context(), opts)
	require.Nil(t, err)
	t.Cleanup(srv.Stop)
	return srv
}

func TestResourceInvalidRequests(t *testing.T) {
	srv := newTestServer(t, nil)
	ctx := t.Context()
	for _, req := range []*rmetav1.GetOptions{
		{}, {Name: "a"}, {Name: "user' OR '1'='1"}, {Uid: "invalid"},
		{Uid: vutils.UUIDv7()}, {Name: "valid", Uid: "invalid"},
	} {
		_, err := srv.GetResource(ctx, req, "core", "v1", ucorev1.KindUser)
		assert.Equal(t, codes.InvalidArgument, status.Code(err))
		_, err = srv.doDelete(ctx, &rmetav1.DeleteOptions{Name: req.Name, Uid: req.Uid}, "core", "v1", ucorev1.KindUser)
		assert.Equal(t, codes.InvalidArgument, status.Code(err))
	}
	for _, req := range []*corev1.User{{}, {Metadata: &metav1.Metadata{}}, {Metadata: &metav1.Metadata{Name: "invalid/name"}}} {
		_, err := srv.CreateResource(ctx, req, "core", "v1", ucorev1.KindUser)
		assert.Equal(t, codes.InvalidArgument, status.Code(err))
		_, _, err = srv.doUpdate(ctx, req, "core", "v1", ucorev1.KindUser)
		assert.Equal(t, codes.InvalidArgument, status.Code(err))
	}
	uid := vutils.UUIDv4()
	_, err := srv.GetResource(ctx, &rmetav1.GetOptions{Uid: uid}, "core", "v1", ucorev1.KindUser)
	assert.Equal(t, codes.NotFound, status.Code(err))
	assert.Contains(t, err.Error(), uid)
	_, err = srv.doDelete(ctx, &rmetav1.DeleteOptions{Uid: uid}, "core", "v1", ucorev1.KindUser)
	assert.Equal(t, codes.NotFound, status.Code(err))
	_, _, err = srv.doUpdate(ctx, &corev1.User{Metadata: &metav1.Metadata{Uid: uid}}, "core", "v1", ucorev1.KindUser)
	assert.Equal(t, codes.NotFound, status.Code(err))

	items, _, err := srv.doList(ctx, &rmetav1.ListOptions{}, "core", "v1", ucorev1.KindUser)
	require.Nil(t, err)
	assert.Empty(t, items)
}

func TestResourceMetadataActor(t *testing.T) {
	srv := newTestServer(t, nil)
	actor := &metav1.ObjectReference{Uid: vutils.UUIDv4(), Kind: "Session", ApiVersion: "core/v1", Name: "actor"}
	data, err := pbutils.MarshalJSON(actor, false)
	require.Nil(t, err)
	ctx := metadata.NewIncomingContext(t.Context(), metadata.Pairs(
		"x-octelium-session-ref", string(data), "x-octelium-req-path", "/create"))
	req := &corev1.User{Metadata: &metav1.Metadata{Name: "actor-test", Uid: vutils.UUIDv4()}}
	original := proto.Clone(req)
	created, err := srv.CreateResource(ctx, req, "core", "v1", ucorev1.KindUser)
	require.Nil(t, err)
	assert.True(t, proto.Equal(original, req))
	assert.NotEqual(t, req.Metadata.Uid, created.GetMetadata().Uid)
	assert.True(t, proto.Equal(actor, created.GetMetadata().ActorRef))
	assert.Equal(t, "create", created.GetMetadata().ActorOperation)
	assert.Equal(t, "core/v1", created.GetApiVersion())
	assert.Equal(t, ucorev1.KindUser, created.GetKind())
	assert.NotNil(t, created.(*corev1.User).Spec)
	assert.NotNil(t, created.(*corev1.User).Status)

	ctx = metadata.NewIncomingContext(t.Context(), metadata.Pairs(
		"x-octelium-session-ref", string(data), "x-octelium-req-path", "/update"))
	update := proto.Clone(created).(*corev1.User)
	update.Metadata.DisplayName = "updated"
	updated, old, err := srv.doUpdate(ctx, update, "core", "v1", ucorev1.KindUser)
	require.Nil(t, err)
	assert.True(t, proto.Equal(created, old))
	assert.Equal(t, created.GetMetadata().ResourceVersion, updated.GetMetadata().LastResourceVersion)
	assert.Equal(t, created.GetMetadata().Uid, updated.GetMetadata().Uid)
	assert.True(t, proto.Equal(created.GetMetadata().CreatedAt, updated.GetMetadata().CreatedAt))
	assert.Equal(t, "update", updated.GetMetadata().ActorOperation)

	ctx = metadata.NewIncomingContext(t.Context(), metadata.Pairs("x-octelium-req-path", "delete"))
	deleted, err := srv.doDelete(ctx, &rmetav1.DeleteOptions{Uid: updated.GetMetadata().Uid}, "core", "v1", ucorev1.KindUser)
	require.Nil(t, err)
	assert.Equal(t, updated.GetMetadata().ResourceVersion, deleted.GetMetadata().LastResourceVersion)
	assert.NotEqual(t, updated.GetMetadata().ResourceVersion, deleted.GetMetadata().ResourceVersion)
	assert.Equal(t, "delete", deleted.GetMetadata().ActorOperation)
	assert.Nil(t, deleted.GetMetadata().ActorRef)

	for _, md := range []metadata.MD{
		{}, {"x-octelium-session-ref": {}}, {"x-octelium-session-ref": {"invalid"}},
		{"x-octelium-session-ref": {`{"uid": 42}`}},
	} {
		ctx := metadata.NewIncomingContext(t.Context(), md)
		assert.Nil(t, getActorRef(ctx))
		assert.Empty(t, getActorOp(ctx))
	}
}

func TestResourceCacheLifecycle(t *testing.T) {
	srv := newTestServer(t, nil)
	ctx := t.Context()
	obj, err := srv.CreateResource(ctx, newTestUser(utilrand.GetRandomStringCanonical(12)), "core", "v1", ucorev1.KindUser)
	require.Nil(t, err)
	md := obj.GetMetadata()
	t.Cleanup(func() { srv.doDeleteCache(context.Background(), obj, "core", "v1", ucorev1.KindUser) })
	for _, req := range []*rmetav1.GetOptions{{Name: md.Name}, {Uid: md.Uid}} {
		got, found, err := srv.doGetCache(ctx, req, "core", "v1", ucorev1.KindUser)
		require.Nil(t, err)
		require.True(t, found)
		assert.True(t, proto.Equal(obj, got))
		got.GetMetadata().DisplayName = "local mutation"
		again, found, err := srv.doGetCache(ctx, req, "core", "v1", ucorev1.KindUser)
		require.Nil(t, err)
		require.True(t, found)
		assert.True(t, proto.Equal(obj, again))
	}
	for _, key := range []string{getObjectKeyByUID(md.Uid), getObjectKeyByName("core", "v1", ucorev1.KindUser, md.Name)} {
		ttl, err := srv.redisC.PTTL(ctx, key).Result()
		require.Nil(t, err)
		assert.Greater(t, ttl, cacheResourceTTL-time.Second)
		assert.LessOrEqual(t, ttl, cacheResourceTTL)
	}

	previous := ldflags.TestMode
	ldflags.TestMode = "false"
	t.Cleanup(func() { ldflags.TestMode = previous })
	got, err := srv.GetResource(ctx, &rmetav1.GetOptions{Uid: md.Uid}, "core", "v1", ucorev1.KindUser)
	require.Nil(t, err)
	assert.True(t, proto.Equal(obj, got))

	for _, req := range []*rmetav1.GetOptions{{Name: md.Name}, {Uid: md.Uid}} {
		key := getObjectKeyByUID(md.Uid)
		if req.Name != "" {
			key = getObjectKeyByName("core", "v1", ucorev1.KindUser, md.Name)
		}
		require.Nil(t, srv.redisC.Set(ctx, key, []byte{255}, time.Minute).Err())
		_, found, err := srv.doGetCache(ctx, req, "core", "v1", ucorev1.KindUser)
		assert.False(t, found)
		assert.Equal(t, codes.Internal, status.Code(err))
		got, err := srv.GetResource(ctx, req, "core", "v1", ucorev1.KindUser)
		require.Nil(t, err)
		assert.True(t, proto.Equal(obj, got))
	}
	srv.doDeleteCache(ctx, obj, "core", "v1", ucorev1.KindUser)
	got, err = srv.GetResource(ctx, &rmetav1.GetOptions{Name: md.Name}, "core", "v1", ucorev1.KindUser)
	require.Nil(t, err)
	assert.True(t, proto.Equal(obj, got))

	_, _, err = srv.doGetCache(ctx, &rmetav1.GetOptions{}, "core", "v1", ucorev1.KindUser)
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
	srv.opts.NewResourceObject = func(string, string, string) (umetav1.ResourceObjectI, error) {
		return nil, fmt.Errorf("factory failed")
	}
	_, found, err := srv.doGetCache(ctx, &rmetav1.GetOptions{Uid: md.Uid}, "core", "v1", ucorev1.KindUser)
	assert.False(t, found)
	assert.Equal(t, codes.Internal, status.Code(err))
}

func TestGetClusterConfigDoesNotSetCache(t *testing.T) {
	srv := newTestServer(t, nil)
	ctx := t.Context()

	obj, err := srv.CreateResource(ctx, &corev1.ClusterConfig{
		Metadata: &metav1.Metadata{
			Name:            "default",
			Uid:             vutils.UUIDv4(),
			ResourceVersion: vutils.UUIDv7(),
		},
		Spec:   &corev1.ClusterConfig_Spec{},
		Status: &corev1.ClusterConfig_Status{},
	}, "core", "v1", ucorev1.KindClusterConfig)
	require.Nil(t, err)
	t.Cleanup(func() { srv.doDeleteCache(context.Background(), obj, "core", "v1", ucorev1.KindClusterConfig) })

	key := getObjectKeyByUID(obj.GetMetadata().Uid)
	exists, err := srv.redisC.Exists(ctx, key).Result()
	require.Nil(t, err)
	require.Equal(t, int64(1), exists)

	srv.doDeleteCache(ctx, obj, "core", "v1", ucorev1.KindClusterConfig)

	cc, err := srv.getClusterConfig(ctx)
	require.Nil(t, err)
	assert.True(t, proto.Equal(obj, cc))

	exists, err = srv.redisC.Exists(ctx, key).Result()
	require.Nil(t, err)
	assert.Equal(t, int64(0), exists)

	got, err := srv.GetResource(ctx, &rmetav1.GetOptions{Name: "default"}, "core", "v1", ucorev1.KindClusterConfig)
	require.Nil(t, err)
	assert.True(t, proto.Equal(obj, got))

	exists, err = srv.redisC.Exists(ctx, key).Result()
	require.Nil(t, err)
	assert.Equal(t, int64(1), exists)
}

func TestResourceCacheUnavailable(t *testing.T) {
	srv := newTestServer(t, nil)
	ctx := t.Context()
	obj, err := srv.CreateResource(ctx, newTestUser(utilrand.GetRandomStringCanonical(12)), "core", "v1", ucorev1.KindUser)
	require.Nil(t, err)
	realRedis := srv.redisC
	srv.doDeleteCache(ctx, obj, "core", "v1", ucorev1.KindUser)
	srv.redisC = redis.NewClient(realRedis.Options())
	require.Nil(t, srv.redisC.Close())
	t.Cleanup(func() { srv.redisC = realRedis })
	previous := ldflags.TestMode
	ldflags.TestMode = "false"
	t.Cleanup(func() { ldflags.TestMode = previous })

	got, err := srv.GetResource(ctx, &rmetav1.GetOptions{Uid: obj.GetMetadata().Uid}, "core", "v1", ucorev1.KindUser)
	require.Nil(t, err)
	assert.True(t, proto.Equal(obj, got))
}

func TestResourceListSelectors(t *testing.T) {
	srv := newTestServer(t, nil)
	ctx := t.Context()
	for _, entry := range []struct {
		name         string
		systemHidden bool
		userHidden   bool
		specLabels   map[string]string
		systemLabels map[string]string
	}{
		{
			"aa",
			false,
			false,
			map[string]string{"team": "red", "env": "prod"},
			map[string]string{"region": "west"},
		},
		{
			"bb",
			true,
			false,
			map[string]string{"team": "blue", "env": "prod"},
			map[string]string{"region": "east"},
		},
		{
			"cc",
			false,
			true,
			map[string]string{"team": "red", "env": "test"},
			map[string]string{"region": "east"},
		},
		{"dd", true, true, nil, nil},
	} {
		_, err := srv.doCreate(ctx, &corev1.User{Metadata: &metav1.Metadata{
			Name: entry.name, IsSystemHidden: entry.systemHidden, IsUserHidden: entry.userHidden,
			SpecLabels: entry.specLabels, SystemLabels: entry.systemLabels,
		}}, "core", "v1", ucorev1.KindUser)
		require.Nil(t, err)
	}
	for _, entry := range []struct {
		name  string
		req   *rmetav1.ListOptions
		names []string
	}{
		{"all", &rmetav1.ListOptions{}, []string{"aa", "bb", "cc", "dd"}},
		{"system-hidden", &rmetav1.ListOptions{ExcludeSystemHidden: true}, []string{"aa", "cc"}},
		{"user-hidden", &rmetav1.ListOptions{ExcludeUserHidden: true}, []string{"aa", "bb"}},
		{
			"both-hidden",
			&rmetav1.ListOptions{ExcludeSystemHidden: true, ExcludeUserHidden: true},
			[]string{"aa"},
		},
		{
			"spec-and",
			&rmetav1.ListOptions{SpecLabels: map[string]string{"team": "red", "env": "prod"}},
			[]string{"aa"},
		},
		{
			"spec-or",
			&rmetav1.ListOptions{SpecLabelsORed: map[string]string{"team": "blue", "env": "test"}},
			[]string{"bb", "cc"},
		},
		{
			"system-and",
			&rmetav1.ListOptions{SystemLabels: map[string]string{"region": "east"}},
			[]string{"bb", "cc"},
		},
		{
			"system-or",
			&rmetav1.ListOptions{SystemLabelsORed: map[string]string{"region": "west", "other": "yes"}},
			[]string{"aa"},
		},
		{
			"combined",
			&rmetav1.ListOptions{
				SpecLabels:       map[string]string{"team": "red"},
				SystemLabelsORed: map[string]string{"region": "east"},
			},
			[]string{"cc"},
		},
		{"escaped-key", &rmetav1.ListOptions{SpecLabels: map[string]string{"x' OR '1'='1": "value"}}, nil},
		{
			"escaped-value",
			&rmetav1.ListOptions{SystemLabelsORed: map[string]string{"region": "east' OR '1'='1"}},
			nil,
		},
	} {
		t.Run(entry.name, func(t *testing.T) {
			items, meta, err := srv.doList(ctx, entry.req, "core", "v1", ucorev1.KindUser)
			require.Nil(t, err)
			var names []string
			for _, item := range items {
				names = append(names, item.GetMetadata().Name)
			}
			assert.Equal(t, entry.names, names)
			assert.Equal(t, uint32(len(entry.names)), meta.TotalCount)
		})
	}
	for _, limit := range []uint32{0, maxItemsPerPage + 1} {
		_, meta, err := srv.doList(ctx, &rmetav1.ListOptions{Paginate: true, ItemsPerPage: limit}, "core", "v1", ucorev1.KindUser)
		require.Nil(t, err)
		expected := uint32(defaultItemsPerPage)
		if limit > maxItemsPerPage {
			expected = maxItemsPerPage
		}
		assert.Equal(t, expected, meta.ItemsPerPage)
		assert.False(t, meta.HasMore)
	}
	_, _, err := srv.doList(ctx, &rmetav1.ListOptions{Paginate: true, Page: 10001}, "core", "v1", ucorev1.KindUser)
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
	_, _, err = srv.doList(ctx, &rmetav1.ListOptions{Filters: []*rmetav1.ListOptions_Filter{nil}}, "core", "v1", ucorev1.KindUser)
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
}

func TestResourceStorageErrors(t *testing.T) {
	srv := newTestServer(t, nil)
	ctx := t.Context()
	obj, err := srv.doCreate(ctx, newTestUser("storage-errors"), "core", "v1", ucorev1.KindUser)
	require.Nil(t, err)
	uid := obj.GetMetadata().Uid

	require.Nil(t, srv.db.Close())
	_, err = srv.doGet(ctx, &rmetav1.GetOptions{Uid: uid}, "core", "v1", ucorev1.KindUser)
	assert.Equal(t, codes.Internal, status.Code(err))
	_, _, err = srv.doList(ctx, &rmetav1.ListOptions{}, "core", "v1", ucorev1.KindUser)
	assert.Equal(t, codes.Internal, status.Code(err))
	_, _, _, _, err = srv.doListAfterID(ctx, "core", "v1", ucorev1.KindUser, 0, 10)
	assert.Equal(t, codes.Internal, status.Code(err))
	_, err = srv.doExistsByUID(ctx, uid)
	assert.NotNil(t, err)
	assert.True(t, grpcerr.IsResourceChanged(srv.getUpdateConflictErr(ctx, obj, "core", "v1", ucorev1.KindUser)))
	_, err = srv.doCreate(ctx, newTestUser("another-user"), "core", "v1", ucorev1.KindUser)
	assert.Equal(t, codes.Internal, status.Code(err))
}

func TestResourceMalformedStorage(t *testing.T) {
	srv := newTestServer(t, nil)
	ctx := t.Context()
	obj, err := srv.doCreate(ctx, newTestUser("malformed-storage"), "core", "v1", ucorev1.KindUser)
	require.Nil(t, err)
	_, err = srv.db.ExecContext(ctx, `UPDATE octelium_resources SET resource = jsonb_set(resource, '{metadata,name}', '42') WHERE uid = $1`, obj.GetMetadata().Uid)
	require.Nil(t, err)
	_, err = srv.doGet(ctx, &rmetav1.GetOptions{Uid: obj.GetMetadata().Uid}, "core", "v1", ucorev1.KindUser)
	assert.Equal(t, codes.Internal, status.Code(err))
	_, _, err = srv.doList(ctx, &rmetav1.ListOptions{}, "core", "v1", ucorev1.KindUser)
	assert.Equal(t, codes.Internal, status.Code(err))
	_, _, _, _, err = srv.doListAfterID(ctx, "core", "v1", ucorev1.KindUser, 0, 10)
	assert.Equal(t, codes.Internal, status.Code(err))

	srv.opts.NewResourceObject = func(string, string, string) (umetav1.ResourceObjectI, error) {
		return nil, fmt.Errorf("factory failed")
	}
	_, err = srv.doGet(ctx, &rmetav1.GetOptions{Uid: obj.GetMetadata().Uid}, "core", "v1", ucorev1.KindUser)
	assert.EqualError(t, err, "factory failed")
	_, _, err = srv.doList(ctx, &rmetav1.ListOptions{}, "core", "v1", ucorev1.KindUser)
	assert.Equal(t, codes.Internal, status.Code(err))
	_, _, _, _, err = srv.doListAfterID(ctx, "core", "v1", ucorev1.KindUser, 0, 10)
	assert.Equal(t, codes.Internal, status.Code(err))
	_, err = srv.doCreate(ctx, newTestUser("factory-errors"), "core", "v1", ucorev1.KindUser)
	assert.EqualError(t, err, "factory failed")
}

func TestResourceNameBoundaries(t *testing.T) {
	for _, name := range []string{
		"ab",
		"aa:bb",
		strings.Repeat("a", 54),
		strings.Repeat("a", 54) + "." + strings.Repeat("b", 54) + "." + strings.Repeat("c", 30),
	} {
		assert.Nil(t, checkName(name), name)
	}
	for _, name := range []string{
		strings.Repeat("a", 55),
		strings.Repeat("a", 54) + "." + strings.Repeat("b", 54) + "." + strings.Repeat("c", 31),
		"aa..bb",
		"aa\x00bb",
		"aa\nbb",
		"aa/../bb",
		"aa.世界",
	} {
		assert.NotNil(t, checkName(name), name)
	}
}

func TestResourceServerLifecycle(t *testing.T) {
	t.Setenv("OCTELIUM_ENABLE_SPIFFE_CSI", "false")
	t.Setenv("SPIFFE_ENDPOINT_SOCKET", "")
	srv := newTestServer(t, nil)
	t.Setenv("OCTELIUM_TEST_RSCSERVER_PORT", "0")
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	assert.Same(t, srv.db, srv.GetDB())
	assert.Same(t, srv.redisC, srv.GetRedisC())
	require.Nil(t, srv.Run(ctx))
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(srv.grpcLis.Addr().(*net.TCPAddr).Port))
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.Nil(t, err)
	defer conn.Close()
	client := rcorev1.NewResourceServiceClient(conn)
	created, err := client.CreateUser(ctx, &corev1.User{Metadata: &metav1.Metadata{Name: "server-lifecycle"}})
	require.Nil(t, err)
	assert.NotEmpty(t, created.Metadata.Uid)
	cacheClient := rcachev1.NewMainServiceClient(conn)
	key := utilrand.GetRandomBytesMust(32)
	_, err = cacheClient.SetCache(ctx, &rcachev1.SetCacheRequest{Key: key, Data: []byte("data"), Duration: durSeconds(30)})
	require.Nil(t, err)
	got, err := cacheClient.GetCache(ctx, &rcachev1.GetCacheRequest{Key: key, Delete: true})
	require.Nil(t, err)
	assert.Equal(t, []byte("data"), got.Data)
	srv.Stop()
	_, err = client.GetUser(ctx, &rmetav1.GetOptions{Uid: created.Metadata.Uid})
	assert.Equal(t, codes.Unavailable, status.Code(err))
}

func TestResourceServerRegistrationError(t *testing.T) {
	t.Setenv("OCTELIUM_ENABLE_SPIFFE_CSI", "false")
	t.Setenv("SPIFFE_ENDPOINT_SOCKET", "")
	srv := newTestServer(t, &Opts{RegisterResourceFn: func(grpc.ServiceRegistrar) error { return fmt.Errorf("registration failed") }})
	assert.EqualError(t, srv.Run(t.Context()), "registration failed")
}

func TestResourceHooks(t *testing.T) {
	for _, op := range []string{"get", "create", "update", "delete", "list"} {
		t.Run(op, func(t *testing.T) {
			srv := newTestServer(t, nil)
			ctx := t.Context()
			created, err := srv.doCreate(ctx, newTestUser("hook-test"), "core", "v1", ucorev1.KindUser)
			require.Nil(t, err)
			uid := created.GetMetadata().Uid
			hookErr := status.Error(codes.PermissionDenied, "hook rejected the request")
			switch op {
			case "get":
				srv.opts.PostGet = func(context.Context, umetav1.ResourceObjectI, string, string, string) error { return hookErr }
				_, err = srv.doGet(ctx, &rmetav1.GetOptions{Uid: uid}, "core", "v1", ucorev1.KindUser)
			case "create":
				srv.opts.PreCreate = func(context.Context, umetav1.ResourceObjectI, string, string, string) error { return hookErr }
				_, err = srv.doCreate(ctx, newTestUser("rejected-create"), "core", "v1", ucorev1.KindUser)
			case "update":
				srv.opts.PreUpdate = func(context.Context, umetav1.ResourceObjectI, umetav1.ResourceObjectI, string, string, string) error {
					return hookErr
				}
				updated := proto.Clone(created).(*corev1.User)
				updated.Metadata.DisplayName = "rejected-update"
				_, _, err = srv.doUpdate(ctx, updated, "core", "v1", ucorev1.KindUser)
			case "delete":
				srv.opts.PreDelete = func(context.Context, umetav1.ResourceObjectI, string, string, string) error { return hookErr }
				_, err = srv.doDelete(ctx, &rmetav1.DeleteOptions{Uid: uid}, "core", "v1", ucorev1.KindUser)
			case "list":
				srv.opts.PostList = func(context.Context, *ObjectList, string, string, string) error { return hookErr }
				_, _, err = srv.doList(ctx, &rmetav1.ListOptions{}, "core", "v1", ucorev1.KindUser)
				assert.ErrorIs(t, err, hookErr)
				_, _, _, _, err = srv.doListAfterID(ctx, "core", "v1", ucorev1.KindUser, 0, 10)
			}
			assert.ErrorIs(t, err, hookErr)
			srv.opts = &Opts{NewResourceObject: vutils.NewResourceObject}
			items, _, err := srv.doList(ctx, &rmetav1.ListOptions{}, "core", "v1", ucorev1.KindUser)
			require.Nil(t, err)
			require.Len(t, items, 1)
			assert.True(t, proto.Equal(created, items[0]))
		})
	}
}

func TestResourceCacheIdentity(t *testing.T) {
	ctx := t.Context()
	srv := &Server{
		redisC: redisutils.NewClient(),
		opts:   &Opts{NewResourceObject: vutils.NewResourceObject},
	}
	t.Cleanup(func() { srv.redisC.Close() })
	original := newTestUser(utilrand.GetRandomStringCanonical(12))
	original.ApiVersion = ucorev1.APIVersion
	original.Kind = ucorev1.KindUser
	nameKey := getObjectKeyByName("core", "v1", ucorev1.KindUser, original.Metadata.Name)
	uidKey := getObjectKeyByUID(original.Metadata.Uid)
	t.Cleanup(func() { srv.redisC.Del(context.Background(), nameKey, uidKey) })

	for _, entry := range []struct {
		name   string
		mutate func(*corev1.User)
		byName bool
		byUID  bool
	}{
		{"valid", func(*corev1.User) {}, true, true},
		{"missing-api-version", func(obj *corev1.User) { obj.ApiVersion = "" }, false, false},
		{"different-api", func(obj *corev1.User) { obj.ApiVersion = "other/v1" }, false, false},
		{"different-version", func(obj *corev1.User) { obj.ApiVersion = "core/v2" }, false, false},
		{"missing-kind", func(obj *corev1.User) { obj.Kind = "" }, false, false},
		{"different-kind", func(obj *corev1.User) { obj.Kind = ucorev1.KindGroup }, false, false},
		{"missing-metadata", func(obj *corev1.User) { obj.Metadata = nil }, false, false},
		{"empty-metadata", func(obj *corev1.User) { obj.Metadata = &metav1.Metadata{} }, false, false},
		{"missing-name", func(obj *corev1.User) { obj.Metadata.Name = "" }, false, false},
		{"missing-uid", func(obj *corev1.User) { obj.Metadata.Uid = "" }, false, false},
		{"different-name", func(obj *corev1.User) { obj.Metadata.Name = "different-name" }, false, true},
		{"different-uid", func(obj *corev1.User) { obj.Metadata.Uid = vutils.UUIDv4() }, true, false},
	} {
		t.Run(entry.name, func(t *testing.T) {
			obj := proto.Clone(original).(*corev1.User)
			entry.mutate(obj)
			data, err := pbutils.Marshal(obj)
			require.Nil(t, err)
			for _, lookup := range []struct {
				req   *rmetav1.GetOptions
				key   string
				found bool
			}{
				{&rmetav1.GetOptions{Name: original.Metadata.Name}, nameKey, entry.byName},
				{&rmetav1.GetOptions{Uid: original.Metadata.Uid}, uidKey, entry.byUID},
				{&rmetav1.GetOptions{Name: original.Metadata.Name, Uid: vutils.UUIDv4()}, nameKey, entry.byName},
			} {
				require.Nil(t, srv.redisC.Set(ctx, lookup.key, data, cacheResourceTTL).Err())
				got, found, err := srv.doGetCache(ctx, lookup.req, "core", "v1", ucorev1.KindUser)
				require.Nil(t, err)
				assert.Equal(t, lookup.found, found)
				if lookup.found {
					assert.True(t, proto.Equal(obj, got))
				} else {
					assert.Nil(t, got)
				}
				stored, err := srv.redisC.Get(ctx, lookup.key).Bytes()
				require.Nil(t, err)
				assert.Equal(t, data, stored)
			}
		})
	}
}

func TestResourceCacheKindIsolation(t *testing.T) {
	srv := newTestServer(t, nil)
	ctx := t.Context()
	name := utilrand.GetRandomStringCanonical(12)
	kinds := []string{ucorev1.KindUser, ucorev1.KindGroup, ucorev1.KindNamespace, ucorev1.KindPolicy}
	objects := map[string]umetav1.ResourceObjectI{}
	for _, kind := range kinds {
		obj := newTestResource(kind)
		obj.GetMetadata().Name = name
		created, err := srv.doCreate(ctx, obj, "core", "v1", kind)
		require.Nil(t, err)
		objects[kind] = created
		t.Cleanup(func() { srv.doDeleteCache(context.Background(), created, "core", "v1", kind) })
	}
	otherVersion, err := srv.doCreate(ctx, &corev1.User{Metadata: &metav1.Metadata{Name: name}}, "core", "v2", ucorev1.KindUser)
	require.Nil(t, err)
	t.Cleanup(func() { srv.doDeleteCache(context.Background(), otherVersion, "core", "v2", ucorev1.KindUser) })
	previous := ldflags.TestMode
	ldflags.TestMode = "false"
	t.Cleanup(func() { ldflags.TestMode = previous })

	for _, sourceKind := range kinds {
		for _, targetKind := range kinds {
			t.Run(fmt.Sprintf("%s-as-%s", sourceKind, targetKind), func(t *testing.T) {
				obj := objects[sourceKind]
				got, err := srv.GetResource(ctx, &rmetav1.GetOptions{Uid: obj.GetMetadata().Uid}, "core", "v1", targetKind)
				if sourceKind == targetKind {
					require.Nil(t, err)
					assert.True(t, proto.Equal(obj, got))
					return
				}
				require.Equal(t, codes.NotFound, status.Code(err))
				assert.Nil(t, got)
				cached, found, err := srv.doGetCache(ctx, &rmetav1.GetOptions{Uid: obj.GetMetadata().Uid}, "core", "v1", sourceKind)
				require.Nil(t, err)
				require.True(t, found)
				assert.True(t, proto.Equal(obj, cached))
			})
		}
		got, err := srv.GetResource(ctx, &rmetav1.GetOptions{Name: name}, "core", "v1", sourceKind)
		require.Nil(t, err)
		assert.True(t, proto.Equal(objects[sourceKind], got))
	}
	for _, entry := range []struct {
		api     string
		version string
		uid     string
	}{
		{"core", "v2", objects[ucorev1.KindUser].GetMetadata().Uid},
		{"core", "v1", otherVersion.GetMetadata().Uid},
		{"other", "v1", objects[ucorev1.KindUser].GetMetadata().Uid},
	} {
		got, err := srv.GetResource(ctx, &rmetav1.GetOptions{Uid: entry.uid}, entry.api, entry.version, ucorev1.KindUser)
		assert.Nil(t, got)
		assert.Equal(t, codes.NotFound, status.Code(err))
	}
	got, err := srv.GetResource(ctx, &rmetav1.GetOptions{Uid: otherVersion.GetMetadata().Uid}, "core", "v2", ucorev1.KindUser)
	require.Nil(t, err)
	assert.True(t, proto.Equal(otherVersion, got))

	user := objects[ucorev1.KindUser]
	wrongGroup := &corev1.Group{
		ApiVersion: ucorev1.APIVersion,
		Kind:       ucorev1.KindGroup,
		Metadata:   proto.Clone(user.GetMetadata()).(*metav1.Metadata),
		Spec:       &corev1.Group_Spec{},
	}
	wrongGroup.Metadata.DisplayName = "wrong-kind"
	_, _, err = srv.doUpdate(ctx, wrongGroup, "core", "v1", ucorev1.KindGroup)
	assert.Equal(t, codes.NotFound, status.Code(err))
	_, err = srv.doDelete(ctx, &rmetav1.DeleteOptions{Uid: user.GetMetadata().Uid}, "core", "v1", ucorev1.KindGroup)
	assert.Equal(t, codes.NotFound, status.Code(err))
	current, err := srv.GetResource(ctx, &rmetav1.GetOptions{Uid: user.GetMetadata().Uid}, "core", "v1", ucorev1.KindUser)
	require.Nil(t, err)
	assert.True(t, proto.Equal(user, current))
	items, _, err := srv.doList(ctx, &rmetav1.ListOptions{}, "core", "v1", ucorev1.KindUser)
	require.Nil(t, err)
	require.Len(t, items, 1)
	assert.True(t, proto.Equal(user, items[0]))
}

func TestResourceCacheIdentityFallback(t *testing.T) {
	srv := newTestServer(t, nil)
	ctx := t.Context()
	created, err := srv.doCreate(ctx, newTestUser(utilrand.GetRandomStringCanonical(12)), "core", "v1", ucorev1.KindUser)
	require.Nil(t, err)
	t.Cleanup(func() { srv.doDeleteCache(context.Background(), created, "core", "v1", ucorev1.KindUser) })
	previous := ldflags.TestMode
	ldflags.TestMode = "false"
	t.Cleanup(func() { ldflags.TestMode = previous })

	for _, byName := range []bool{false, true} {
		for _, invalid := range []*corev1.User{
			{},
			{ApiVersion: ucorev1.APIVersion, Kind: ucorev1.KindUser},
			{
				ApiVersion: ucorev1.APIVersion,
				Kind:       ucorev1.KindUser,
				Metadata:   &metav1.Metadata{Uid: vutils.UUIDv4(), Name: "wrong-identity"},
			},
		} {
			req := &rmetav1.GetOptions{Uid: created.GetMetadata().Uid}
			key := getObjectKeyByUID(created.GetMetadata().Uid)
			if byName {
				req = &rmetav1.GetOptions{Name: created.GetMetadata().Name}
				key = getObjectKeyByName("core", "v1", ucorev1.KindUser, created.GetMetadata().Name)
			}
			data, err := pbutils.Marshal(invalid)
			require.Nil(t, err)
			require.Nil(t, srv.redisC.Set(ctx, key, data, cacheResourceTTL).Err())
			got, err := srv.GetResource(ctx, req, "core", "v1", ucorev1.KindUser)
			require.Nil(t, err)
			assert.True(t, proto.Equal(created, got))
			cached, found, err := srv.doGetCache(ctx, req, "core", "v1", ucorev1.KindUser)
			require.Nil(t, err)
			require.True(t, found)
			assert.True(t, proto.Equal(created, cached))
		}
	}
}

const uniqueNameIndex = "idx_octelium_resources_api_version_kind_name"

func assertUniqueNameIndex(t *testing.T, db *sql.DB) {
	t.Helper()
	var def string
	var valid bool
	require.Nil(t, db.QueryRowContext(t.Context(), `SELECT pg_get_indexdef(indexrelid), indisunique AND indisvalid
		FROM pg_index WHERE indexrelid = to_regclass($1)`, uniqueNameIndex).Scan(&def, &valid))
	assert.True(t, valid)
	assert.Contains(t, def, "CREATE UNIQUE INDEX")
	assert.Equal(t, 4, strings.Count(def, `COLLATE "C"`), def)
}

func hasUniqueNameIndex(t *testing.T, db *sql.DB) bool {
	t.Helper()
	var exists bool
	require.Nil(t, db.QueryRowContext(t.Context(),
		"SELECT to_regclass($1) IS NOT NULL", uniqueNameIndex).Scan(&exists))
	return exists
}

func insertRawUser(ctx context.Context, db *sql.DB, obj *corev1.User) error {
	data, err := pbutils.MarshalJSON(obj, false)
	if err != nil {
		return err
	}
	_, err = db.ExecContext(ctx, `INSERT INTO octelium_resources
		(uid, created_at, api, version, kind, resource) VALUES ($1, $2, $3, $4, $5, $6)`,
		obj.Metadata.Uid, obj.Metadata.CreatedAt.AsTime(), "core", "v1", ucorev1.KindUser, string(data))
	return err
}

func newRawUser(name string) *corev1.User {
	obj := newTestUser(name)
	obj.ApiVersion = ucorev1.APIVersion
	obj.Kind = ucorev1.KindUser
	obj.Metadata.CreatedAt = pbutils.Now()
	return obj
}

func TestCreateConcurrentNames(t *testing.T) {
	srv := newTestServer(t, nil)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	servers := []*Server{srv}
	for range 2 {
		other, err := NewServer(ctx, nil)
		require.Nil(t, err)
		t.Cleanup(other.Stop)
		servers = append(servers, other)
	}
	_, err := srv.db.ExecContext(ctx, fmt.Sprintf(
		"ALTER DATABASE %s SET default_transaction_isolation TO 'repeatable read'",
		os.Getenv("OCTELIUM_POSTGRES_DATABASE")))
	require.Nil(t, err)
	const count = 24
	entered := make(chan struct{}, count)
	release := make(chan struct{})
	for _, server := range servers {
		server.db.SetMaxIdleConns(0)
		server.db.SetMaxOpenConns(8)
		server.opts.PreCreate = func(ctx context.Context, _ umetav1.ResourceObjectI, _, _, _ string) error {
			entered <- struct{}{}
			select {
			case <-release:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}
	}
	name := utilrand.GetRandomStringCanonical(12)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var winners []umetav1.ResourceObjectI
	conflicts := 0
	for i := range count {
		wg.Go(func() {
			obj := newTestUser(name)
			obj.Metadata.DisplayName = fmt.Sprintf("writer-%d", i)
			created, err := servers[i%len(servers)].doCreate(ctx, obj, "core", "v1", ucorev1.KindUser)
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				winners = append(winners, created)
			} else {
				assert.True(t, grpcerr.AlreadyExists(err), "%+v", err)
				conflicts++
			}
		})
	}
	for range count {
		select {
		case <-entered:
		case <-ctx.Done():
			require.FailNow(t, "Timed out waiting for concurrent creates")
		}
	}
	close(release)
	wg.Wait()
	require.Len(t, winners, 1)
	assert.Equal(t, count-1, conflicts)
	t.Cleanup(func() { srv.doDeleteCache(context.Background(), winners[0], "core", "v1", ucorev1.KindUser) })
	items, _, err := srv.doList(ctx, &rmetav1.ListOptions{}, "core", "v1", ucorev1.KindUser)
	require.Nil(t, err)
	require.Len(t, items, 1)
	assert.True(t, proto.Equal(winners[0], items[0]))
}

func TestCreateConflictAfterCheck(t *testing.T) {
	srv := newTestServer(t, nil)
	ctx := t.Context()
	other, err := NewServer(ctx, nil)
	require.Nil(t, err)
	t.Cleanup(other.Stop)
	name := utilrand.GetRandomStringCanonical(12)
	var winner umetav1.ResourceObjectI
	var loserUID string
	srv.opts.PreCreate = func(ctx context.Context, req umetav1.ResourceObjectI, api, version, kind string) error {
		loserUID = req.GetMetadata().Uid
		var err error
		winner, err = other.doCreate(ctx, newTestUser(name), api, version, kind)
		return err
	}
	_, err = srv.doCreate(ctx, newTestUser(name), "core", "v1", ucorev1.KindUser)
	assert.True(t, grpcerr.AlreadyExists(err), "%+v", err)
	require.NotNil(t, winner)
	t.Cleanup(func() { srv.doDeleteCache(context.Background(), winner, "core", "v1", ucorev1.KindUser) })
	require.NotEmpty(t, loserUID)
	exists, err := srv.doExistsByUID(ctx, loserUID)
	require.Nil(t, err)
	assert.False(t, exists)
	items, _, err := srv.doList(ctx, &rmetav1.ListOptions{}, "core", "v1", ucorev1.KindUser)
	require.Nil(t, err)
	require.Len(t, items, 1)
	assert.True(t, proto.Equal(winner, items[0]))
}

func TestUpdateNameConflict(t *testing.T) {
	srv := newTestServer(t, nil)
	ctx := t.Context()
	var objs []umetav1.ResourceObjectI
	for range 2 {
		created, err := srv.doCreate(ctx, newTestUser(utilrand.GetRandomStringCanonical(12)), "core", "v1", ucorev1.KindUser)
		require.Nil(t, err)
		t.Cleanup(func() { srv.doDeleteCache(context.Background(), created, "core", "v1", ucorev1.KindUser) })
		objs = append(objs, created)
	}
	renamed := proto.Clone(objs[1]).(*corev1.User)
	renamed.Metadata.Name = objs[0].GetMetadata().Name
	_, _, err := srv.doUpdate(ctx, renamed, "core", "v1", ucorev1.KindUser)
	assert.True(t, grpcerr.AlreadyExists(err), "%+v", err)
	for _, obj := range objs {
		got, err := srv.doGet(ctx, &rmetav1.GetOptions{Uid: obj.GetMetadata().Uid}, "core", "v1", ucorev1.KindUser)
		require.Nil(t, err)
		assert.True(t, proto.Equal(obj, got))
	}
	updated := proto.Clone(objs[1]).(*corev1.User)
	updated.Metadata.DisplayName = "updated"
	_, _, err = srv.doUpdate(ctx, updated, "core", "v1", ucorev1.KindUser)
	require.Nil(t, err)
}

func TestMigrateUniqueNameIndex(t *testing.T) {
	srv := newTestServer(t, nil)
	ctx := t.Context()
	assertUniqueNameIndex(t, srv.db)
	core, logs := observer.New(zap.ErrorLevel)
	defer zap.ReplaceGlobals(zap.New(core))()
	for range 3 {
		_, err := srv.db.ExecContext(ctx, "DROP INDEX "+uniqueNameIndex)
		require.Nil(t, err)
		errs := make(chan error, 8)
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() { errs <- postgresutils.Migrate(ctx, srv.db) })
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			require.Nil(t, err)
		}
		assertUniqueNameIndex(t, srv.db)
	}
	require.Nil(t, postgresutils.Migrate(ctx, srv.db))
	assertUniqueNameIndex(t, srv.db)
	assert.Zero(t, logs.Len(), "%+v", logs.All())
	err := insertRawUser(ctx, srv.db, newRawUser(utilrand.GetRandomStringCanonical(12)))
	require.Nil(t, err)
}

func TestMigrateLegacyDuplicates(t *testing.T) {
	srv := newTestServer(t, nil)
	ctx := t.Context()
	_, err := srv.db.ExecContext(ctx, "DROP INDEX "+uniqueNameIndex)
	require.Nil(t, err)
	name := utilrand.GetRandomStringCanonical(12)
	var legacy []*corev1.User
	for range 2 {
		obj := newRawUser(name)
		require.Nil(t, insertRawUser(ctx, srv.db, obj))
		legacy = append(legacy, obj)
	}

	core, logs := observer.New(zap.ErrorLevel)
	defer zap.ReplaceGlobals(zap.New(core))()
	upgraded, err := NewServer(ctx, nil)
	require.Nil(t, err)
	defer upgraded.Stop()
	entries := logs.FilterMessageSnippet("unique resource names").All()
	require.Len(t, entries, 1)
	assert.Contains(t, entries[0].ContextMap()["detail"], name)
	assert.False(t, hasUniqueNameIndex(t, upgraded.db))

	for _, obj := range legacy {
		got, err := upgraded.doGet(ctx, &rmetav1.GetOptions{Uid: obj.Metadata.Uid}, "core", "v1", ucorev1.KindUser)
		require.Nil(t, err)
		assert.True(t, proto.Equal(obj, got))
	}
	_, err = upgraded.doCreate(ctx, newTestUser(name), "core", "v1", ucorev1.KindUser)
	assert.True(t, grpcerr.AlreadyExists(err), "%+v", err)
	updated := proto.Clone(legacy[0]).(*corev1.User)
	updated.Metadata.DisplayName = "legacy-update"
	_, _, err = upgraded.doUpdate(ctx, updated, "core", "v1", ucorev1.KindUser)
	require.Nil(t, err)
	_, err = upgraded.doDelete(ctx, &rmetav1.DeleteOptions{Uid: legacy[1].Metadata.Uid}, "core", "v1", ucorev1.KindUser)
	require.Nil(t, err)

	logs.TakeAll()
	require.Nil(t, postgresutils.Migrate(ctx, upgraded.db))
	assert.Zero(t, logs.Len(), "%+v", logs.All())
	assertUniqueNameIndex(t, upgraded.db)
	assert.True(t, postgresutils.IsUniqueViolation(insertRawUser(ctx, upgraded.db, newRawUser(name))))

	_, err = upgraded.doDelete(ctx, &rmetav1.DeleteOptions{Uid: legacy[0].Metadata.Uid}, "core", "v1", ucorev1.KindUser)
	require.Nil(t, err)
	created, err := upgraded.doCreate(ctx, newTestUser(name), "core", "v1", ucorev1.KindUser)
	require.Nil(t, err)
	defer upgraded.doDeleteCache(context.Background(), created, "core", "v1", ucorev1.KindUser)
	items, _, err := upgraded.doList(ctx, &rmetav1.ListOptions{}, "core", "v1", ucorev1.KindUser)
	require.Nil(t, err)
	require.Len(t, items, 1)
	assert.True(t, proto.Equal(created, items[0]))
}

func TestMigrateDeadWriter(t *testing.T) {
	srv := newTestServer(t, nil)
	ctx := t.Context()
	usr, err := srv.doCreate(ctx, newTestUser(utilrand.GetRandomStringCanonical(12)), "core", "v1", ucorev1.KindUser)
	require.Nil(t, err)
	other, err := srv.doCreate(ctx, newTestUser(utilrand.GetRandomStringCanonical(12)), "core", "v1", ucorev1.KindUser)
	require.Nil(t, err)

	db, err := postgresutils.NewDB()
	require.Nil(t, err)
	defer db.Close()
	tx, err := db.BeginTx(ctx, nil)
	require.Nil(t, err)
	defer tx.Rollback()
	_, err = tx.ExecContext(ctx, "UPDATE octelium_resources SET kind = kind WHERE uid = $1", other.GetMetadata().Uid)
	require.Nil(t, err)

	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	for range 3 {
		restarted, err := NewServer(ctx, nil)
		require.Nil(t, err, "%+v", err)
		defer restarted.Stop()
		for _, s := range []*Server{srv, restarted} {
			usr.GetMetadata().DisplayName = utilrand.GetRandomStringCanonical(12)
			usr, _, err = s.doUpdate(ctx, usr, "core", "v1", ucorev1.KindUser)
			require.Nil(t, err, "%+v", err)
			created, err := s.doCreate(ctx, newTestUser(utilrand.GetRandomStringCanonical(12)), "core", "v1", ucorev1.KindUser)
			require.Nil(t, err, "%+v", err)
			_, err = s.doDelete(ctx, &rmetav1.DeleteOptions{Uid: created.GetMetadata().Uid}, "core", "v1", ucorev1.KindUser)
			require.Nil(t, err, "%+v", err)
		}
	}
}

func TestStartupConcurrentNewDatabase(t *testing.T) {
	db, _ := newStartupDatabase(t)
	type result struct {
		server *Server
		err    error
	}
	results := make(chan result, 6)
	for range 6 {
		go func() {
			server, err := NewServer(t.Context(), nil)
			results <- result{server, err}
		}()
	}
	for range 6 {
		got := <-results
		if assert.Nil(t, got.err, "%+v", got.err) {
			defer got.server.Stop()
		}
	}
	assertUniqueNameIndex(t, db)
	assertListIndex(t, db)
}

const listIndex = "idx_octelium_resources_api_version_kind_id"

func assertListIndex(t *testing.T, db *sql.DB) {
	t.Helper()
	var def string
	var valid bool
	require.Nil(t, db.QueryRowContext(t.Context(), `SELECT pg_get_indexdef(indexrelid), indisvalid
		FROM pg_index WHERE indexrelid = to_regclass($1)`, listIndex).Scan(&def, &valid))
	assert.True(t, valid)
	assert.Contains(t, def, "(api, version, kind, id) WHERE (id > 0)")
}

func TestMigrateListIndexConcurrent(t *testing.T) {
	srv := newTestServer(t, nil)
	ctx := t.Context()
	assertListIndex(t, srv.db)
	core, logs := observer.New(zap.WarnLevel)
	defer zap.ReplaceGlobals(zap.New(core))()
	for range 5 {
		_, err := srv.db.ExecContext(ctx, "DROP INDEX "+listIndex)
		require.Nil(t, err)
		errs := make(chan error, 8)
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() { errs <- postgresutils.Migrate(ctx, srv.db) })
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			require.Nil(t, err)
		}
		assertListIndex(t, srv.db)
		assertUniqueNameIndex(t, srv.db)
	}
	assert.Zero(t, logs.Len(), "%+v", logs.All())
}

func TestListIndexUpgrade(t *testing.T) {
	srv := newTestServer(t, nil)
	ctx := t.Context()
	_, err := srv.db.ExecContext(ctx, "DROP INDEX "+listIndex)
	require.Nil(t, err)

	var legacy []umetav1.ResourceObjectI
	for range 50 {
		obj, err := srv.doCreate(ctx, newTestUser(utilrand.GetRandomStringCanonical(12)), "core", "v1", ucorev1.KindUser)
		require.Nil(t, err)
		legacy = append(legacy, obj)
	}

	stopCh := make(chan struct{})
	liveCh := make(chan []umetav1.ResourceObjectI, 4)
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			var objs []umetav1.ResourceObjectI
			defer func() { liveCh <- objs }()
			for {
				select {
				case <-stopCh:
					return
				default:
				}
				obj, err := srv.doCreate(ctx, newTestUser(utilrand.GetRandomStringCanonical(12)), "core", "v1", ucorev1.KindUser)
				if !assert.Nil(t, err, "%+v", err) {
					return
				}
				obj.GetMetadata().DisplayName = "updated"
				obj, _, err = srv.doUpdate(ctx, obj, "core", "v1", ucorev1.KindUser)
				if !assert.Nil(t, err, "%+v", err) {
					return
				}
				objs = append(objs, obj)
			}
		})
	}

	var servers []*Server
	for range 3 {
		upgraded, err := NewServer(ctx, nil)
		require.Nil(t, err)
		defer upgraded.Stop()
		assertListIndex(t, upgraded.db)
		servers = append(servers, upgraded)
	}
	close(stopCh)
	wg.Wait()
	close(liveCh)
	want := map[string]umetav1.ResourceObjectI{}
	for _, obj := range legacy {
		want[obj.GetMetadata().Uid] = obj
	}
	for objs := range liveCh {
		assert.NotEmpty(t, objs)
		for _, obj := range objs {
			want[obj.GetMetadata().Uid] = obj
		}
	}

	for _, s := range append(servers, srv) {
		items, meta, err := s.doList(ctx, &rmetav1.ListOptions{}, "core", "v1", ucorev1.KindUser)
		require.Nil(t, err)
		assert.Equal(t, uint32(len(want)), meta.TotalCount)
		require.Len(t, items, len(want))
		for i, item := range items {
			assert.True(t, proto.Equal(want[item.GetMetadata().Uid], item))
			if i < len(legacy) {
				assert.Equal(t, legacy[i].GetMetadata().Uid, item.GetMetadata().Uid)
			}
		}

		watched, _, _, hasMore, err := s.doListAfterID(ctx, "core", "v1", ucorev1.KindUser, 0, uint(len(want))+1)
		require.Nil(t, err)
		assert.False(t, hasMore)
		require.Len(t, watched, len(want))
		for i, item := range watched {
			assert.True(t, proto.Equal(items[i], item))
		}
	}

	_, err = srv.doDelete(ctx, &rmetav1.DeleteOptions{Uid: legacy[0].GetMetadata().Uid}, "core", "v1", ucorev1.KindUser)
	require.Nil(t, err)
	items, _, err := servers[0].doList(ctx, &rmetav1.ListOptions{}, "core", "v1", ucorev1.KindUser)
	require.Nil(t, err)
	assert.Len(t, items, len(want)-1)
}

func TestListIndexPlans(t *testing.T) {
	srv := newTestServer(t, nil)
	ctx := t.Context()
	const api, version = ucorev1.API, ucorev1.Version

	usr, err := srv.doCreate(ctx, newTestUser(utilrand.GetRandomStringCanonical(12)), api, version, ucorev1.KindUser)
	require.Nil(t, err)
	_, err = srv.db.ExecContext(ctx, "ALTER TABLE octelium_resources SET (autovacuum_enabled = false)")
	require.Nil(t, err)
	_, err = srv.db.ExecContext(ctx, `INSERT INTO octelium_resources (uid, created_at, api, version, kind, resource)
		SELECT uid, now(), 'core', 'v1', kind, jsonb_build_object('apiVersion', 'core/v1', 'kind', kind,
			'metadata', jsonb_build_object('uid', uid, 'name', kind || '-' || i, 'displayName', repeat('a', 200)),
			'spec', '{}'::jsonb, 'status', '{}'::jsonb)
		FROM (SELECT i, gen_random_uuid()::text AS uid, CASE WHEN i % 1000 = 0 THEN 'Gateway' ELSE 'User' END AS kind
			FROM generate_series(1, 5000) AS i) AS items`)
	require.Nil(t, err)

	db, err := postgresutils.NewDB()
	require.Nil(t, err)
	defer db.Close()

	getPlan := func(prefix string, runFn func()) string {
		_, err := db.ExecContext(ctx, `SELECT pg_terminate_backend(pid) FROM pg_stat_activity
			WHERE datname = current_database() AND pid <> pg_backend_pid()`)
		require.Nil(t, err)
		require.Eventually(t, func() bool { return srv.db.PingContext(ctx) == nil }, 5*time.Second, 10*time.Millisecond)
		runFn()
		var query string
		require.Nil(t, db.QueryRowContext(ctx, `SELECT query FROM pg_stat_activity
			WHERE datname = current_database() AND pid <> pg_backend_pid() AND query LIKE $1`, prefix+"%").Scan(&query))
		rows, err := db.QueryContext(ctx, "EXPLAIN "+query)
		require.Nil(t, err)
		defer rows.Close()
		var ret []string
		for rows.Next() {
			var line string
			require.Nil(t, rows.Scan(&line))
			ret = append(ret, line)
		}
		require.Nil(t, rows.Err())
		return strings.Join(ret, "\n")
	}

	db.SetMaxOpenConns(1)
	for _, hasStats := range []bool{false, true} {
		if hasStats {
			_, err := db.ExecContext(ctx, "ANALYZE octelium_resources")
			require.Nil(t, err)
		}

		for _, req := range []*rmetav1.GetOptions{
			{Name: usr.GetMetadata().Name},
			{Uid: usr.GetMetadata().Uid},
		} {
			plan := getPlan(`SELECT "resource" FROM`, func() {
				got, err := srv.doGet(ctx, req, api, version, ucorev1.KindUser)
				require.Nil(t, err)
				assert.True(t, proto.Equal(usr, got))
			})
			assert.NotContains(t, plan, listIndex, "%t", hasStats)
			assert.NotContains(t, plan, "Seq Scan", "%t", hasStats)
		}

		for _, req := range []*rmetav1.ListOptions{
			{}, {Paginate: true, ItemsPerPage: 2}, {ExcludeSystemHidden: true, ExcludeUserHidden: true},
			{OrderBy: []*rmetav1.ListOptions_OrderBy{{Type: rmetav1.ListOptions_OrderBy_TYPE_NAME}}},
			{OrderBy: []*rmetav1.ListOptions_OrderBy{{
				Type: rmetav1.ListOptions_OrderBy_TYPE_CREATED_AT, Mode: rmetav1.ListOptions_OrderBy_MODE_DESC}}},
		} {
			plan := getPlan(`SELECT "resource", count(*)`, func() {
				_, meta, err := srv.doList(ctx, req, api, version, ucorev1.KindGateway)
				require.Nil(t, err)
				assert.Equal(t, uint32(5), meta.TotalCount)
			})
			assert.Contains(t, plan, listIndex, "%t %+v", hasStats, req)
		}

		for _, afterID := range []int64{0, 2500, 1 << 40} {
			plan := getPlan(`SELECT "id", "resource"`, func() {
				_, _, _, _, err := srv.doListAfterID(ctx, api, version, ucorev1.KindGateway, afterID, 500)
				require.Nil(t, err)
			})
			if hasStats && afterID == 1<<40 {
				assert.NotContains(t, plan, "Seq Scan")
				continue
			}
			assert.Contains(t, plan, listIndex, "%t %d", hasStats, afterID)
		}
	}
}

func newStartupDatabase(t *testing.T) (*sql.DB, string) {
	t.Helper()
	t.Setenv("PGAPPNAME", "gen011-control")
	for key, value := range map[string]string{
		"OCTELIUM_POSTGRES_HOST": "localhost", "OCTELIUM_POSTGRES_USERNAME": "postgres",
		"OCTELIUM_POSTGRES_PASSWORD": "postgres", "OCTELIUM_POSTGRES_NOSSL": "true", "OCTELIUM_POSTGRES_PORT": "5432",
	} {
		t.Setenv(key, value)
	}
	name := "gen011" + utilrand.GetRandomStringLowercase(10)
	admin, err := postgresutils.NewDBWithNODB()
	require.NoError(t, err)
	_, err = admin.ExecContext(t.Context(), "CREATE DATABASE "+name)
	require.NoError(t, err)
	t.Setenv("OCTELIUM_POSTGRES_DATABASE", name)
	connectionURL, err := url.Parse(postgresutils.GetPostgresURLFromArgs(&postgresutils.PostgresDBArgs{
		Host: "localhost", Port: 5432, Username: "postgres", Password: "postgres", DB: name, NoSSL: true,
	}))
	require.NoError(t, err)
	parameters := connectionURL.Query()
	parameters.Set("application_name", "gen011-control")
	connectionURL.RawQuery = parameters.Encode()
	db, err := postgresutils.NewDBWithURL(connectionURL.String())
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, db.Close())
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, err := admin.ExecContext(ctx, "DROP DATABASE "+name+" WITH (FORCE)")
		require.NoError(t, err)
		require.NoError(t, admin.Close())
	})
	return db, name
}

func TestServerStartupQueryContext(t *testing.T) {
	for _, mode := range []string{"cancel", "deadline", "probe-error", "migration-error", "migration-cancel", "migration-deadline", "migrated-locked", "successful-startup-context-ends"} {
		t.Run(mode, func(t *testing.T) {
			db, name := newStartupDatabase(t)
			body := "RETURN 'startup-test';"
			if mode == "cancel" || mode == "deadline" {
				body = "PERFORM pg_sleep(30); " + body
			} else if mode == "probe-error" {
				body = "RAISE EXCEPTION 'injected startup failure';"
			}
			_, err := db.ExecContext(t.Context(), fmt.Sprintf("CREATE FUNCTION public.current_database() RETURNS name LANGUAGE plpgsql AS $$ BEGIN %s END $$", body))
			require.NoError(t, err)
			_, err = db.ExecContext(t.Context(), "ALTER DATABASE "+name+" SET search_path TO public, pg_catalog")
			require.NoError(t, err)
			if mode == "migration-error" {
				_, err = db.ExecContext(t.Context(), "CREATE TABLE octelium_resources (id INTEGER)")
				require.NoError(t, err)
			}
			var migrationLock *sql.Tx
			if mode == "migration-cancel" || mode == "migration-deadline" || mode == "migrated-locked" {
				require.NoError(t, postgresutils.Migrate(t.Context(), db))
				if mode != "migrated-locked" {
					_, err = db.ExecContext(t.Context(), "DROP INDEX "+uniqueNameIndex)
					require.NoError(t, err)
				}
				migrationLock, err = db.BeginTx(t.Context(), nil)
				require.NoError(t, err)
				defer migrationLock.Rollback()
				_, err = migrationLock.ExecContext(t.Context(), "LOCK TABLE octelium_resources IN ACCESS EXCLUSIVE MODE")
				require.NoError(t, err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if mode == "deadline" || mode == "migration-deadline" {
				ctx, cancel = context.WithTimeout(ctx, time.Second)
				defer cancel()
			}
			t.Setenv("PGAPPNAME", "gen011-startup")
			type result struct {
				server *Server
				err    error
			}
			done := make(chan result, 1)
			go func() {
				server, err := NewServer(ctx, nil)
				done <- result{server, err}
			}()
			if mode == "cancel" || mode == "deadline" || mode == "migration-cancel" || mode == "migration-deadline" {
				require.Eventually(t, func() bool {
					var count int
					query := "SELECT count(*) FROM pg_stat_activity WHERE datname = $1 AND application_name = 'gen011-startup' AND query = 'SELECT current_database();' AND state = 'active'"
					if migrationLock != nil {
						query = "SELECT count(*) FROM pg_stat_activity WHERE datname = $1 AND application_name = 'gen011-startup' AND wait_event_type = 'Lock'"
					}
					err := db.QueryRowContext(t.Context(), query, name).Scan(&count)
					return err == nil && count == 1
				}, 750*time.Millisecond, 10*time.Millisecond)
				if mode == "cancel" || mode == "migration-cancel" {
					cancel()
				}
			}
			var got result
			select {
			case got = <-done:
			case <-time.After(2 * time.Second):
				_, stopErr := db.ExecContext(t.Context(), "SELECT pg_cancel_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND application_name = 'gen011-startup'", name)
				require.NoError(t, stopErr)
				got = <-done
				if got.server != nil {
					got.server.Stop()
				}
				t.Fatal("Resource-server startup ignored the query context")
			}
			if mode == "successful-startup-context-ends" || mode == "migrated-locked" {
				require.NoError(t, got.err)
				require.NotNil(t, got.server)
				defer got.server.Stop()
				cancel()
				require.NoError(t, got.server.GetDB().PingContext(t.Context()))
				return
			}
			if migrationLock != nil {
				require.NoError(t, migrationLock.Rollback())
			}
			require.Error(t, got.err)
			assert.Nil(t, got.server)
			if mode == "cancel" || mode == "migration-cancel" {
				assert.ErrorIs(t, got.err, context.Canceled)
			} else if mode == "deadline" || mode == "migration-deadline" {
				assert.ErrorIs(t, got.err, context.DeadlineExceeded)
			}
			require.Eventually(t, func() bool {
				var count int
				err := db.QueryRowContext(t.Context(), "SELECT count(*) FROM pg_stat_activity WHERE datname = $1 AND application_name = 'gen011-startup'", name).Scan(&count)
				return err == nil && count == 0
			}, time.Second, 10*time.Millisecond)
			if !strings.HasPrefix(mode, "migration-") {
				var exists bool
				require.NoError(t, db.QueryRowContext(t.Context(), "SELECT to_regclass('octelium_resources') IS NOT NULL").Scan(&exists))
				assert.False(t, exists)
			}
		})
	}
}

func TestServerStartupAlreadyCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	server, err := NewServer(ctx, nil)
	require.ErrorIs(t, err, context.Canceled)
	assert.Nil(t, server)
	require.ErrorIs(t, (&Server{}).Run(ctx), context.Canceled)
}

type startupPingHook struct {
	ping func() error
}

func (h startupPingHook) DialHook(next redis.DialHook) redis.DialHook { return next }

func (h startupPingHook) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		if cmd.Name() == "ping" {
			return h.ping()
		}
		return next(ctx, cmd)
	}
}

func (h startupPingHook) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}

func TestServerStartupWaitCancellation(t *testing.T) {
	for _, mode := range []string{"redis-backoff", "occupied-port"} {
		t.Run(mode, func(t *testing.T) {
			db, _ := newStartupDatabase(t)
			require.NoError(t, db.PingContext(t.Context()))
			server, err := NewServer(t.Context(), nil)
			require.NoError(t, err)
			defer server.Stop()
			previous := ldflags.TestMode
			ldflags.TestMode = "true"
			t.Cleanup(func() { ldflags.TestMode = previous })
			listener, err := net.Listen("tcp", ":0")
			require.NoError(t, err)
			defer listener.Close()
			t.Setenv("OCTELIUM_TEST_RSCSERVER_PORT", strconv.Itoa(listener.Addr().(*net.TCPAddr).Port))
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			pings := 0
			server.redisC.AddHook(startupPingHook{ping: func() error {
				pings++
				if pings == 1 && mode == "redis-backoff" {
					cancel()
					return context.Canceled
				}
				if pings == 1 && mode == "occupied-port" {
					time.AfterFunc(50*time.Millisecond, cancel)
				}
				return nil
			}})
			started := time.Now()
			err = server.Run(ctx)
			require.ErrorIs(t, err, context.Canceled)
			assert.Less(t, time.Since(started), time.Second)
			assert.Equal(t, 1, pings)
		})
	}
}

func TestServerStartupHandshakeCancellation(t *testing.T) {
	for _, mode := range []string{"startup", "tls", "deadline"} {
		t.Run(mode, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			defer listener.Close()
			t.Setenv("OCTELIUM_POSTGRES_HOST", "127.0.0.1")
			t.Setenv("OCTELIUM_POSTGRES_PORT", strconv.Itoa(listener.Addr().(*net.TCPAddr).Port))
			t.Setenv("OCTELIUM_POSTGRES_NOSSL", strconv.FormatBool(mode != "tls"))
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if mode == "deadline" {
				ctx, cancel = context.WithTimeout(ctx, 100*time.Millisecond)
				defer cancel()
			}
			done := make(chan error, 1)
			go func() {
				server, err := NewServer(ctx, nil)
				if server != nil {
					server.Stop()
				}
				done <- err
			}()
			require.NoError(t, listener.(*net.TCPListener).SetDeadline(time.Now().Add(time.Second)))
			connection, err := listener.Accept()
			require.NoError(t, err)
			defer connection.Close()
			require.NoError(t, connection.SetReadDeadline(time.Now().Add(time.Second)))
			header := make([]byte, 8)
			_, err = io.ReadFull(connection, header)
			require.NoError(t, err)
			if mode == "tls" {
				assert.EqualValues(t, 80877103, binary.BigEndian.Uint32(header[4:]))
				_, err = connection.Write([]byte{'S'})
				require.NoError(t, err)
				_, err = io.ReadFull(connection, make([]byte, 5))
				require.NoError(t, err)
			}
			if mode != "deadline" {
				cancel()
			}
			select {
			case err := <-done:
				if mode == "deadline" {
					require.ErrorIs(t, err, context.DeadlineExceeded)
				} else {
					require.ErrorIs(t, err, context.Canceled)
				}
			case <-time.After(time.Second):
				connection.Close()
				t.Fatal("The PostgreSQL startup handshake ignored cancellation")
			}
			_, err = io.Copy(io.Discard, connection)
			require.NoError(t, err)
		})
	}
}

func TestStartupDialerRelease(t *testing.T) {
	for _, mode := range []string{"released", "cancelled", "release-before-dial", "concurrent"} {
		t.Run(mode, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			defer listener.Close()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			dialer := &startupDialer{ctx: ctx}
			defer dialer.finish()
			if mode == "release-before-dial" {
				dialer.finish()
				cancel()
			}
			connection, err := dialer.DialContext(t.Context(), "tcp", listener.Addr().String())
			require.NoError(t, err)
			defer connection.Close()
			peer, err := listener.Accept()
			require.NoError(t, err)
			defer peer.Close()
			switch mode {
			case "released":
				dialer.finish()
				cancel()
			case "cancelled":
				cancel()
			case "concurrent":
				var group sync.WaitGroup
				group.Go(cancel)
				group.Go(dialer.finish)
				group.Wait()
			}
			if mode == "cancelled" {
				require.NoError(t, peer.SetReadDeadline(time.Now().Add(time.Second)))
				_, err := peer.Read(make([]byte, 1))
				require.ErrorIs(t, err, io.EOF)
			} else if mode != "concurrent" {
				require.NoError(t, connection.SetWriteDeadline(time.Now().Add(time.Second)))
				_, err := connection.Write([]byte{'x'})
				require.NoError(t, err)
				var value [1]byte
				_, err = io.ReadFull(peer, value[:])
				require.NoError(t, err)
				assert.Equal(t, byte('x'), value[0])
			}
		})
	}
}
