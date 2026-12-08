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

package watcher

import (
	"context"
	"errors"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/common/identityassertion"
	"github.com/octelium/octelium/cluster/common/tests"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/stretchr/testify/assert"
)

func TestRunIdentityAssertionKeys(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	fakeC := tst.C

	w := InitWatcher(fakeC.OcteliumC)

	doneCh := make(chan struct{})
	go func() {
		w.runIdentityAssertionKeys(ctx)
		close(doneCh)
	}()

	assert.Eventually(t, func() bool {
		secrets, err := identityassertion.ListKeySecrets(ctx, fakeC.OcteliumC)
		return err == nil && len(secrets) == 1
	}, 10*time.Second, 50*time.Millisecond, "the first key must be created at startup")

	cancel()
	select {
	case <-doneCh:
	case <-time.After(10 * time.Second):
		t.Fatal("runIdentityAssertionKeys did not exit after the context was cancelled")
	}

	secrets, err := identityassertion.ListKeySecrets(context.Background(), fakeC.OcteliumC)
	assert.Nil(t, err)
	assert.Equal(t, 1, len(secrets))
}

func TestRunIdentityAssertionKeysLoop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var mu sync.Mutex
		var lists, creates int
		var secrets []*corev1.Secret

		get := func() (int, int) {
			mu.Lock()
			defer mu.Unlock()
			return lists, creates
		}

		coreC := &fakeCoreC{
			listSecret: func(in *rmetav1.ListOptions) (*corev1.SecretList, error) {
				mu.Lock()
				defer mu.Unlock()
				assert.Equal(t, map[string]string{identityassertion.KeySecretLabel: "true"}, in.SystemLabels)
				lists++
				if lists <= 2 {
					return nil, errors.New("could not list Secrets")
				}
				return &corev1.SecretList{Items: secrets}, nil
			},
			createSecret: func(in *corev1.Secret) (*corev1.Secret, error) {
				mu.Lock()
				defer mu.Unlock()
				creates++
				in.Metadata.CreatedAt = pbutils.Now()
				secrets = append(secrets, in)
				return in, nil
			},
		}

		w := InitWatcher(&fakeOcteliumC{coreC: coreC})
		done := make(chan struct{})
		go func() {
			w.runIdentityAssertionKeys(ctx)
			close(done)
		}()

		synctest.Wait()
		l, c := get()
		assert.Equal(t, 1, l, "the keys must be rotated at startup")
		assert.Equal(t, 0, c)

		time.Sleep(identityAssertionKeysRetryInterval)
		synctest.Wait()
		l, c = get()
		assert.Equal(t, 2, l, "a failed rotation must be retried quickly")
		assert.Equal(t, 0, c)

		time.Sleep(identityAssertionKeysRetryInterval)
		synctest.Wait()
		l, c = get()
		assert.Equal(t, 3, l)
		assert.Equal(t, 1, c, "the first key must be created")

		time.Sleep(identityAssertionKeysInterval - time.Second)
		synctest.Wait()
		l, c = get()
		assert.Equal(t, 3, l, "a successful rotation must wait for the regular interval")

		time.Sleep(time.Second)
		synctest.Wait()
		l, c = get()
		assert.Equal(t, 4, l)
		assert.Equal(t, 1, c, "an existing key must not be rotated before the rotation interval")

		cancel()
		<-done
	})
}
