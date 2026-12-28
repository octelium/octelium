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

package cluster_config

import (
	"context"
	"time"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/common/ccctl"
	"github.com/octelium/octelium/cluster/common/octeliumc"
	"github.com/octelium/octelium/cluster/nocturne/nocturne/metricutils"
	"github.com/octelium/octelium/pkg/apiutils/ucorev1"
	"github.com/octelium/octelium/pkg/apiutils/umetav1"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/octelium/octelium/pkg/grpcerr"
	"go.uber.org/zap"
	"k8s.io/client-go/util/workqueue"
)

const (
	policyTriggerName = "cc-global"

	resyncInterval   = 5 * time.Minute
	reconcileTimeout = 2 * time.Minute
	retryMinInterval = 200 * time.Millisecond
	retryMaxInterval = 30 * time.Second
)

type Controller struct {
	octeliumC octeliumc.ClientInterface
	ccCtl     *ccctl.Controller
	queue     workqueue.TypedRateLimitingInterface[string]
	metrics   *metricutils.Reconciler
}

func NewController(ctx context.Context, octeliumC octeliumc.ClientInterface) (*Controller, error) {
	ret := &Controller{
		octeliumC: octeliumC,
		queue: workqueue.NewTypedRateLimitingQueue(
			workqueue.NewTypedItemExponentialFailureRateLimiter[string](retryMinInterval, retryMaxInterval)),
	}

	ret.metrics = metricutils.NewReconciler(ucorev1.APIVersion, ucorev1.KindClusterConfig, ret.queue)

	var err error
	ret.ccCtl, err = ccctl.New(ctx, octeliumC, &ccctl.Opts{
		OnUpdate: ret.onUpdate,
	})
	if err != nil {
		return nil, err
	}

	return ret, nil
}

func (c *Controller) Run(ctx context.Context) error {
	if err := c.ccCtl.Run(ctx); err != nil {
		return err
	}

	go c.runWorker(ctx)
	go c.runResync(ctx)

	return nil
}

func (c *Controller) onUpdate(ctx context.Context, new, old *corev1.ClusterConfig) error {
	c.queue.Add(policyTriggerName)

	return nil
}

func (c *Controller) runResync(ctx context.Context) {
	defer c.queue.ShutDown()

	ticker := time.NewTicker(resyncInterval)
	defer ticker.Stop()

	for {
		c.queue.Add(policyTriggerName)

		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (c *Controller) runWorker(ctx context.Context) {
	for {
		name, shutdown := c.queue.Get()
		if shutdown || ctx.Err() != nil {
			return
		}

		func() {
			defer c.queue.Done(name)

			startedAt := time.Now()
			err := c.reconcile(ctx)
			c.metrics.AddResult(ctx, name, startedAt, err)
			if err != nil {
				zap.L().Warn("Could not set the ClusterConfig PolicyTrigger. Trying again...",
					zap.Int("attempt", c.queue.NumRequeues(name)+1),
					zap.Error(err))
				c.queue.AddRateLimited(name)
				return
			}

			c.queue.Forget(name)
		}()
	}
}

func (c *Controller) reconcile(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, reconcileTimeout)
	defer cancel()

	cc, err := c.getClusterConfig(ctx)
	if err != nil {
		return err
	}

	return c.setPolicyTrigger(ctx, cc)
}

func (c *Controller) getClusterConfig(ctx context.Context) (*corev1.ClusterConfig, error) {
	ret, err := c.octeliumC.CoreV1Utils().GetClusterConfig(ctx)
	if err != nil {
		return nil, err
	}

	if cc := c.ccCtl.Get(); cc.Metadata.Uid == ret.Metadata.Uid &&
		cc.Metadata.ResourceVersion > ret.Metadata.ResourceVersion {
		return cc, nil
	}

	return ret, nil
}

func (c *Controller) setPolicyTrigger(ctx context.Context, cc *corev1.ClusterConfig) error {
	authorization := &corev1.ClusterConfig_Spec_Authorization{
		Policies:       cc.Spec.Authorization.GetPolicies(),
		InlinePolicies: cc.Spec.Authorization.GetInlinePolicies(),
	}
	preCondition := &corev1.PolicyTrigger_Status_PreCondition{
		Type: &corev1.PolicyTrigger_Status_PreCondition_MatchAny{
			MatchAny: true,
		},
	}

	pt, err := c.octeliumC.CoreC().GetPolicyTrigger(ctx, &rmetav1.GetOptions{
		Name: policyTriggerName,
	})
	if err != nil {
		if !grpcerr.IsNotFound(err) {
			return err
		}
		if len(authorization.Policies) == 0 && len(authorization.InlinePolicies) == 0 {
			return nil
		}

		_, err = c.octeliumC.CoreC().CreatePolicyTrigger(ctx, &corev1.PolicyTrigger{
			Metadata: &metav1.Metadata{
				Name: policyTriggerName,
			},
			Spec: &corev1.PolicyTrigger_Spec{},
			Status: &corev1.PolicyTrigger_Status{
				OwnerRef:       umetav1.GetObjectReference(cc),
				PreCondition:   preCondition,
				Policies:       authorization.Policies,
				InlinePolicies: authorization.InlinePolicies,
			},
		})
		if err != nil {
			return err
		}

		zap.L().Info("Created the ClusterConfig PolicyTrigger",
			zap.Strings("policies", authorization.Policies),
			zap.Int("inlinePolicies", len(authorization.InlinePolicies)))
		return nil
	}

	if pbutils.IsEqual(pt.Status.PreCondition, preCondition) &&
		pbutils.IsEqual(authorization, &corev1.ClusterConfig_Spec_Authorization{
			Policies:       pt.Status.Policies,
			InlinePolicies: pt.Status.InlinePolicies,
		}) {
		return nil
	}

	pt.Status.OwnerRef = umetav1.GetObjectReference(cc)
	pt.Status.PreCondition = preCondition
	pt.Status.Policies = authorization.Policies
	pt.Status.InlinePolicies = authorization.InlinePolicies

	if _, err := c.octeliumC.CoreC().UpdatePolicyTrigger(ctx, pt); err != nil {
		return err
	}

	zap.L().Info("Updated the ClusterConfig PolicyTrigger",
		zap.Strings("policies", authorization.Policies),
		zap.Int("inlinePolicies", len(authorization.InlinePolicies)))

	return nil
}
