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

package svccontroller

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"sync"

	"github.com/octelium/octelium/cluster/common/k8sretry"
	k8scorev1 "k8s.io/api/core/v1"
	k8smetav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/pager"
)

type k8sUpstreamKind int

const (
	k8sUpstreamKindDeployment k8sUpstreamKind = iota + 1
	k8sUpstreamKindService
	k8sUpstreamKindSecret
)

type k8sUpstreamResource struct {
	kind k8sUpstreamKind
	name string
}

type k8sUpstreamStore struct {
	k8sC kubernetes.Interface

	mu       sync.Mutex
	isLoaded bool
	items    map[string]map[k8sUpstreamResource]struct{}
}

func newK8sUpstreamStore(k8sC kubernetes.Interface) *k8sUpstreamStore {
	return &k8sUpstreamStore{
		k8sC:  k8sC,
		items: make(map[string]map[k8sUpstreamResource]struct{}),
	}
}

func (s *k8sUpstreamStore) add(owner string, rsc k8sUpstreamResource) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.doAdd(owner, rsc)
}

func (s *k8sUpstreamStore) doAdd(owner string, rsc k8sUpstreamResource) {
	if s.items[owner] == nil {
		s.items[owner] = make(map[k8sUpstreamResource]struct{})
	}
	s.items[owner][rsc] = struct{}{}
}

func (s *k8sUpstreamStore) remove(owner string, rsc k8sUpstreamResource) {
	s.mu.Lock()
	defer s.mu.Unlock()

	delete(s.items[owner], rsc)
	if len(s.items[owner]) == 0 {
		delete(s.items, owner)
	}
}

func (s *k8sUpstreamStore) removeOwner(owner string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	delete(s.items, owner)
}

func (s *k8sUpstreamStore) list(ctx context.Context, owner string) ([]k8sUpstreamResource, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.isLoaded {
		if err := s.load(ctx); err != nil {
			return nil, err
		}
		s.isLoaded = true
	}

	ret := make([]k8sUpstreamResource, 0, len(s.items[owner]))
	for rsc := range s.items[owner] {
		ret = append(ret, rsc)
	}

	slices.SortFunc(ret, func(a, b k8sUpstreamResource) int {
		return cmp.Or(cmp.Compare(a.kind, b.kind), cmp.Compare(a.name, b.name))
	})

	return ret, nil
}

func (s *k8sUpstreamStore) load(ctx context.Context) error {
	doLoad := func(kind k8sUpstreamKind, listFn pager.ListPageFunc) error {
		return pager.New(func(ctx context.Context, opts k8smetav1.ListOptions) (runtime.Object, error) {
			return k8sretry.Read(ctx, func(ctx context.Context) (runtime.Object, error) {
				return listFn(ctx, opts)
			})
		}).EachListItem(ctx, k8smetav1.ListOptions{}, func(obj runtime.Object) error {
			itm, ok := obj.(k8smetav1.Object)
			if !ok {
				return nil
			}
			owner := k8smetav1.GetControllerOf(itm)
			if owner == nil || !isK8sUpstreamOwner(owner) || !isK8sUpstreamName(kind, owner.Name, itm.GetName()) {
				return nil
			}
			s.doAdd(owner.Name, k8sUpstreamResource{kind: kind, name: itm.GetName()})
			return nil
		})
	}

	if err := doLoad(k8sUpstreamKindDeployment,
		func(ctx context.Context, opts k8smetav1.ListOptions) (runtime.Object, error) {
			return s.k8sC.AppsV1().Deployments(ns).List(ctx, opts)
		}); err != nil {
		return err
	}

	if err := doLoad(k8sUpstreamKindService,
		func(ctx context.Context, opts k8smetav1.ListOptions) (runtime.Object, error) {
			return s.k8sC.CoreV1().Services(ns).List(ctx, opts)
		}); err != nil {
		return err
	}

	return doLoad(k8sUpstreamKindSecret,
		func(ctx context.Context, opts k8smetav1.ListOptions) (runtime.Object, error) {
			return s.k8sC.CoreV1().Secrets(ns).List(ctx, opts)
		})
}

func isK8sUpstreamOwner(owner *k8smetav1.OwnerReference) bool {
	return owner.APIVersion == k8scorev1.SchemeGroupVersion.String() && owner.Kind == "ConfigMap"
}

func isK8sUpstreamName(kind k8sUpstreamKind, owner, name string) bool {
	if kind == k8sUpstreamKindSecret {
		return strings.HasPrefix(name, "svc-env-") || strings.HasPrefix(name, "regcred-")
	}

	return strings.HasPrefix(name, "upstream-"+owner+"-")
}
