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

package admin

import (
	"context"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/cluster/common/celengine"
	"github.com/octelium/octelium/cluster/common/octeliumc"
)

type Server struct {
	octeliumC octeliumc.ClientInterface
	corev1.UnimplementedMainServiceServer
	isEmbedded bool
	celEngine  *celengine.CELEngine
}

type Opts struct {
	OcteliumC  octeliumc.ClientInterface
	IsEmbedded bool
}

func NewServer(ctx context.Context, opts *Opts) (*Server, error) {
	celEngine, err := celengine.New(ctx, &celengine.Opts{})
	if err != nil {
		return nil, err
	}

	return &Server{
		octeliumC:  opts.OcteliumC,
		isEmbedded: opts.IsEmbedded,
		celEngine:  celEngine,
	}, nil
}
