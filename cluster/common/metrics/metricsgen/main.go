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

package main

import (
	"os"

	"github.com/octelium/octelium/cluster/common/components"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/pkg/errors"
	"go.uber.org/zap"
)

func main() {
	if err := doMain(); err != nil {
		zap.L().Fatal("Could not generate the metrics", zap.Error(err))
	}
}

func doMain() error {
	if len(os.Args) != 2 {
		return errors.Errorf("The output path must be set")
	}

	out, err := metrics.ExportDefinitions(components.ComponentNamespaceOctelium)
	if err != nil {
		return err
	}

	return os.WriteFile(os.Args[1], out, 0644)
}
