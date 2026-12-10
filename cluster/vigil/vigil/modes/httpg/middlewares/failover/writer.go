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

package failover

import (
	"bufio"
	"maps"
	"net"
	"net/http"

	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares"
)

type gateState int

const (
	gatePending gateState = iota
	gateCommitted
	gateDiscarded
)

type gatedWriter struct {
	w      http.ResponseWriter
	reqCtx *middlewares.RequestContext
	header http.Header
	state  gateState
}

func newGatedWriter(w http.ResponseWriter, reqCtx *middlewares.RequestContext) *gatedWriter {
	return &gatedWriter{
		w:      w,
		reqCtx: reqCtx,
		header: w.Header().Clone(),
	}
}

func (g *gatedWriter) Header() http.Header {
	if g.state == gateCommitted {
		return g.w.Header()
	}

	return g.header
}

func (g *gatedWriter) WriteHeader(statusCode int) {
	switch g.state {
	case gateCommitted:
		g.w.WriteHeader(statusCode)
		return
	case gateDiscarded:
		return
	}

	if statusCode >= 100 && statusCode < 200 && statusCode != http.StatusSwitchingProtocols {
		return
	}

	if g.reqCtx.UpstreamOutcome.IsFailover {
		g.state = gateDiscarded
		return
	}

	g.commit()
	g.w.WriteHeader(statusCode)
}

func (g *gatedWriter) Write(p []byte) (int, error) {
	if g.state == gatePending {
		g.WriteHeader(http.StatusOK)
	}

	if g.state == gateDiscarded {
		return len(p), nil
	}

	return g.w.Write(p)
}

func (g *gatedWriter) Flush() {
	if g.state != gateCommitted {
		return
	}

	http.NewResponseController(g.w).Flush()
}

func (g *gatedWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	switch g.state {
	case gateDiscarded:
		return nil, nil, http.ErrNotSupported
	case gatePending:
		g.commit()
	}

	return http.NewResponseController(g.w).Hijack()
}

func (g *gatedWriter) Unwrap() http.ResponseWriter {
	return g.w
}

func (g *gatedWriter) commit() {
	dst := g.w.Header()
	clear(dst)
	maps.Copy(dst, g.header)
	g.state = gateCommitted
}

func (g *gatedWriter) finish() bool {
	switch g.state {
	case gateCommitted:
		return false
	case gateDiscarded:
		return true
	}

	if g.reqCtx.UpstreamOutcome.IsFailover {
		g.state = gateDiscarded
		return true
	}

	g.commit()
	return false
}
