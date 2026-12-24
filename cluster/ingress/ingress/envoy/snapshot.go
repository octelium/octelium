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
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"

	"github.com/envoyproxy/go-control-plane/pkg/cache/types"
	cache "github.com/envoyproxy/go-control-plane/pkg/cache/v3"
	"github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	"go.uber.org/zap"
)

type resourceVersion struct {
	hash    string
	version string
}

func (s *Server) setSnapshot(ctx context.Context, rscMap map[resource.Type][]types.Resource) error {
	snap := &cache.Snapshot{}
	versions := make(map[resource.Type]resourceVersion, len(rscMap))
	changed := make(map[resource.Type]string)

	for typ, items := range rscMap {
		rscs := cache.NewResources("", items)

		hash, err := getResourcesHash(rscs.Items)
		if err != nil {
			return err
		}

		version := s.versions[typ]
		if version.hash != hash {
			version = resourceVersion{
				hash:    hash,
				version: fmt.Sprintf("octelium-%s-%s", hash[:12], utilrand.GetRandomStringLowercase(10)),
			}
			changed[typ] = version.version
		}

		rscs.Version = version.version
		versions[typ] = version
		snap.Resources[cache.GetResponseType(typ)] = rscs
	}

	if len(changed) == 0 {
		zap.L().Debug("No changes since the last Envoy snapshot")
		return nil
	}

	zap.L().Info("Setting a new Envoy snapshot", zap.Any("versions", changed))

	s.versions = nil
	if err := s.snapshotCache.SetSnapshot(ctx, "octelium-ingress", snap); err != nil {
		return err
	}
	s.versions = versions

	return nil
}

func (s *Server) getVersion(node, typ string) string {
	snap, err := s.snapshotCache.GetSnapshot(node)
	if err != nil {
		return ""
	}

	return snap.GetVersion(typ)
}

func getResourcesHash(items map[string]types.ResourceWithTTL) (string, error) {
	h := sha256.New()

	for _, name := range slices.Sorted(maps.Keys(items)) {
		b, err := cache.MarshalResource(items[name].Resource)
		if err != nil {
			return "", err
		}

		sum := sha256.Sum256(b)
		h.Write(sum[:])
	}

	return hex.EncodeToString(h.Sum(nil)), nil
}
