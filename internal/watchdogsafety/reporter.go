/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package watchdogsafety

import (
	"context"
	"strconv"
	"strings"
	"time"

	"github.com/medik8s/common/pkg/watchdoginfo"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/manager"

	v1alpha1 "github.com/medik8s/self-node-remediation/v5/api/v1alpha1"
)

// ReportInterval is how often agents refresh their node annotations so the
// controller can distinguish fresh reports from stale ones. Three report
// intervals fit into the default freshness window.
const ReportInterval = watchdoginfo.DefaultReportInterval

// FreshnessWindow is how old a report may be before the rollup stops
// trusting it (the controllers' aggregation parameter).
const FreshnessWindow = watchdoginfo.DefaultFreshnessWindow

// report writes the per-node watchdog truth: node annotations (machine
// record), the SNRWatchdogArmed node condition (human/console summary) and
// metrics. Events are emitted on state transitions only.
func (m *Manager) report(ctx context.Context) error {
	state := m.currentState()
	nowayout := m.currentNowayout()
	blockers := m.currentBlockers()
	device := m.currentDevicePath()

	node := &corev1.Node{}
	key := types.NamespacedName{Name: m.cfg.NodeName}
	if err := m.cfg.Reader.Get(ctx, key, node); err != nil {
		return err
	}

	annotationsBase := node.DeepCopy()
	if node.Annotations == nil {
		node.Annotations = map[string]string{}
	}
	node.Annotations[WatchdogStateAnnotation] = state.String()
	node.Annotations[WatchdogNowayoutAnnotation] = nowayout.String()
	node.Annotations[WatchdogObservedGenerationAnnotation] = strconv.FormatInt(m.currentGeneration, 10)
	node.Annotations[WatchdogReportTimeAnnotation] = time.Now().UTC().Format(time.RFC3339)
	if len(blockers) > 0 {
		node.Annotations[WatchdogDisarmBlockedByAnnotation] = strings.Join(blockers, ",")
	} else {
		delete(node.Annotations, WatchdogDisarmBlockedByAnnotation)
	}
	node.Annotations[WatchdogDeviceAnnotation] = device

	if err := m.cfg.Client.Patch(ctx, node, client.MergeFrom(annotationsBase)); err != nil {
		return err
	}

	// The condition lives on the status subresource (separate patch).
	condStatus, reason, message := stateCondition(state)
	statusBase := node.DeepCopy()
	m.setNodeCondition(node, condStatus, reason, message)
	if err := m.cfg.Client.Status().Patch(ctx, node, client.MergeFrom(statusBase)); err != nil {
		// Annotation-only reporting must survive a condition patch
		// failure (e.g. APIServer change during shutdown); log and
		// continue so metrics/events still update.
		m.log.Error(err, "failed to update the SNRWatchdogArmed node condition")
	}

	m.updateMetrics(state, nowayout, device)
	m.emitEvents(state, nowayout)
	return nil
}

// setNodeCondition sets or updates the SNRWatchdogArmed condition on the
// node's status in place.
func (m *Manager) setNodeCondition(node *corev1.Node, status corev1.ConditionStatus, reason, message string) {
	now := metav1.NewTime(time.Now().UTC())
	for i := range node.Status.Conditions {
		if node.Status.Conditions[i].Type == SNRWatchdogArmedConditionType {
			cond := &node.Status.Conditions[i]
			if cond.Status != status {
				cond.LastTransitionTime = now
			}
			cond.Status = status
			cond.Reason = reason
			cond.Message = message
			cond.LastHeartbeatTime = now
			return
		}
	}
	node.Status.Conditions = append(node.Status.Conditions, corev1.NodeCondition{
		Type:               SNRWatchdogArmedConditionType,
		Status:             status,
		Reason:             reason,
		Message:            message,
		LastTransitionTime: now,
		LastHeartbeatTime:  now,
	})
}

// updateMetrics keeps the agent gauges coherent with the reported state.
func (m *Manager) updateMetrics(state watchdoginfo.NodeState, nowayout watchdoginfo.NowayoutValue, device string) {
	nodeName := m.cfg.NodeName

	nowayoutValue := 1.0
	switch nowayout {
	case watchdoginfo.NowayoutFalse:
		nowayoutValue = 0.0
	case watchdoginfo.NowayoutTrue, watchdoginfo.NowayoutUnknown:
		nowayoutValue = 1.0
	}
	nowayoutMetric.WithLabelValues(device).Set(nowayoutValue)

	armedMetric.WithLabelValues(nodeName).Set(boolToFloat(state == watchdoginfo.NodeStateArmed))
	nowayoutHoldMetric.WithLabelValues(nodeName).Set(boolToFloat(state == watchdoginfo.NodeStateNowayoutHold))
	disarmActive := state == watchdoginfo.NodeStateDisarmed ||
		state == watchdoginfo.NodeStateNowayoutHold ||
		state == watchdoginfo.NodeStateUnknown
	disarmActiveMetric.WithLabelValues(nodeName).Set(boolToFloat(disarmActive))
}

func boolToFloat(b bool) float64 {
	if b {
		return 1.0
	}
	return 0.0
}

// emitEvents fires events on state transitions and on notable findings so
// transitions leave an audit trail visible on the node.
func (m *Manager) emitEvents(state watchdoginfo.NodeState, nowayout watchdoginfo.NowayoutValue) {
	// Transition events on the node.
	if state != m.lastState {
		switch state {
		case watchdoginfo.NodeStateDisarmed:
			m.recorderEventf(corev1.EventTypeNormal, EventReasonWatchdogDisarmed,
				"watchdog disarmed by config (watchdogMode=Disarmed); detection stays on, fencing suppressed")
		case watchdoginfo.NodeStateArmed:
			if m.lastState != "" {
				m.recorderEventf(corev1.EventTypeNormal, EventReasonWatchdogArmed,
					"watchdog re-armed; fencing restored")
			}
		case watchdoginfo.NodeStateNowayoutHold:
			m.recorderEventf(corev1.EventTypeWarning, EventReasonWatchdogDisarmed,
				"disarm entered nowayout-hold: the watchdog could not be stopped, petting it forever and fencing is suppressed; plan a controlled node reboot")
		}
		if len(m.currentBlockers()) > 0 {
			m.recorderEventf(corev1.EventTypeWarning, EventReasonWatchdogDisarmBlocked,
				"disarm deferred by in-flight remediation: %s", strings.Join(m.currentBlockers(), ", "))
		}
		m.lastState = state
	}

	// The nowayout finding is evented once per generation (it is a
	// durable kernel state; re-eventing every report would spam).
	if nowayout == watchdoginfo.NowayoutTrue && m.lastReportedGeneration != m.currentGeneration {
		m.recorderEventf(corev1.EventTypeWarning, EventReasonWatchdogNowayoutDetected,
			"nowayout=1 on %s: the watchdog can never be stopped once started; arming follows watchdogNowayoutPolicy - set AllowNowayout to arm anyway",
			m.currentDevicePath())
	}
	m.lastReportedGeneration = m.currentGeneration
}

// recorderEventf emits an event on this agent's node object.
func (m *Manager) recorderEventf(eventType, reason, messageFmt string, args ...interface{}) {
	if m.cfg.Recorder == nil {
		return
	}
	node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: m.cfg.NodeName}}
	m.cfg.Recorder.Eventf(node, eventType, reason, messageFmt, args...)
}

// SetupWithManager registers the config-CR watch and the runnable group
// (lifecycle owner + periodic reporter) with the agent's manager.
//
// RBAC (additive, agent-side): the node condition requires the nodes/status
// subresource specifically - SBR precedent (SBRStorageUnhealthy). No nodes
// wildcard is granted beyond what the manager already has.
//
//+kubebuilder:rbac:groups="",resources=nodes,verbs=get;list;watch;patch
//+kubebuilder:rbac:groups="",resources=nodes/status,verbs=get;update;patch
//+kubebuilder:rbac:groups="",resources=events,verbs=create;patch
//+kubebuilder:rbac:groups=self-node-remediation.medik8s.io,resources=selfnoderemediationconfigs,verbs=get;list;watch
//+kubebuilder:rbac:groups=self-node-remediation.medik8s.io,resources=selfnoderemediations,verbs=get;list;watch

func (m *Manager) SetupWithManager(mgr ctrl.Manager) error {
	if err := ctrl.NewControllerManagedBy(mgr).
		Named("watchdog-safety-config").
		For(&v1alpha1.SelfNodeRemediationConfig{}).
		Complete(m); err != nil {
		return err
	}
	return mgr.Add(manager.RunnableFunc(m.run))
}

// run starts the lifecycle goroutine (when attached) and the periodic
// reporter, and reports immediately at startup.
func (m *Manager) run(ctx context.Context) error {
	// Run the lifecycle owner in its own goroutine: it must not block
	// (and must outlive) the reporting loop.
	if m.lifecycle != nil {
		go func() {
			_ = m.lifecycle.Run(ctx)
		}()
	}

	// First report right away (after the watchdog settled, when it
	// exists - the state is only final then).
	if m.cfg.Watchdog != nil {
		select {
		case <-m.cfg.Watchdog.Started():
		case <-ctx.Done():
			return nil
		}
	}
	if err := m.report(ctx); err != nil {
		m.log.Error(err, "initial watchdog safety report failed")
	}

	ticker := time.NewTicker(ReportInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			// Final report so shutdown states (e.g. disarm at
			// exit) are not left stale. Bounded, best effort.
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			if err := m.report(shutdownCtx); err != nil {
				m.log.Error(err, "final watchdog safety report failed")
			}
			cancel()
			return nil
		case <-ticker.C:
			if err := m.report(ctx); err != nil {
				m.log.Error(err, "periodic watchdog safety report failed")
			}
		case <-m.reportSignal:
			if err := m.report(ctx); err != nil {
				m.log.Error(err, "triggered watchdog safety report failed")
			}
		}
	}
}

// Reconcile implements reconcile.Reconciler for the config-CR watch: on
// every config change the agent applies the new mode/policy/disarm policy
// and re-reports with the new generation. This is the live-disarm
// propagation path - no DaemonSet roll, no pod restart. The lifecycle's
// OnChange callback triggers the follow-up report once the transition
// completes (or is deferred by the in-flight gate).
func (m *Manager) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	if req.Namespace != m.cfg.Namespace || req.Name != v1alpha1.ConfigCRName {
		return ctrl.Result{}, nil
	}

	config := m.ReadConfig(ctx)
	m.ApplyConfig(config)

	if err := m.report(ctx); err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{}, nil
}
