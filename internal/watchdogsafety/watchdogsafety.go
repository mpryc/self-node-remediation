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

// Package watchdogsafety implements the agent-side watchdog-safety
// machinery for SNR: the nowayout probe reporting, the arming policy, the
// live disarm (maintenance mode) lifecycle wiring, and the per-node
// reporting (annotations, node condition, metrics, events) that the
// operator's config-CR controller aggregates.
package watchdogsafety

import (
	"context"
	"fmt"

	"github.com/go-logr/logr"
	"github.com/medik8s/common/pkg/watchdoginfo"
	"github.com/prometheus/client_golang/prometheus"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/metrics"

	v1alpha1 "github.com/medik8s/self-node-remediation/v5/api/v1alpha1"
	"github.com/medik8s/self-node-remediation/v5/internal/watchdog"
)

// Agent-written node annotations: the per-node watchdog truth the config-CR
// controller aggregates. Keys are namespaced by the operator, values are
// shared vocabulary with pkg/watchdoginfo.
const (
	// WatchdogStateAnnotation carries the watchdog state:
	// armed|disarmed|nowayout-hold|unarmed-blocked|unknown.
	WatchdogStateAnnotation = "self-node-remediation.medik8s.io/watchdog-state"
	// WatchdogNowayoutAnnotation carries the nowayout finding:
	// true|false|unknown.
	WatchdogNowayoutAnnotation = "self-node-remediation.medik8s.io/watchdog-nowayout"
	// WatchdogObservedGenerationAnnotation carries the config CR
	// metadata.generation the agent acted on. Reports from an older
	// generation never confirm a newer request.
	WatchdogObservedGenerationAnnotation = "self-node-remediation.medik8s.io/watchdog-observed-generation"
	// WatchdogReportTimeAnnotation carries the RFC3339 report timestamp;
	// the controller's freshness window is computed against it.
	WatchdogReportTimeAnnotation = "self-node-remediation.medik8s.io/watchdog-report-time"
	// WatchdogDisarmBlockedByAnnotation carries the comma-separated
	// remediation CR names holding a disarm request back (absent when not
	// blocked).
	WatchdogDisarmBlockedByAnnotation = "self-node-remediation.medik8s.io/watchdog-disarm-blocked-by"
	// WatchdogDeviceAnnotation carries the resolved device node path the
	// agent uses (diagnostics; empty when no device).
	WatchdogDeviceAnnotation = "self-node-remediation.medik8s.io/watchdog-device"
)

// SNRWatchdogArmedConditionType is the per-node condition maintained by the
// agent (the SBRStorageUnhealthy precedent). Rendered in
// `kubectl describe node` and the OCP console Node tab.
const SNRWatchdogArmedConditionType = "SNRWatchdogArmed"

// Condition reasons on the SNRWatchdogArmed node condition.
const (
	ReasonArmed            = "Armed"
	ReasonDisarmedByConfig = "DisarmedByConfig"
	ReasonNowayoutHold     = "NowayoutHold"
	ReasonUnarmedBlocked   = "UnarmedBlocked"
	ReasonDeviceHeld       = "DeviceHeld"
	ReasonWatchdogMissing  = "WatchdogUnavailable"
)

// Event reasons.
const (
	EventReasonWatchdogNowayoutDetected = "WatchdogNowayout"
	EventReasonWatchdogDisarmed         = "WatchdogDisarmed"
	EventReasonWatchdogArmed            = "WatchdogArmed"
	EventReasonWatchdogDisarmBlocked    = "WatchdogDisarmBlocked"
	EventReasonRemediationDeferred      = "RemediationDeferred"
)

// NhcTimedOutAnnotation marks a remediation abandoned by NHC (shared
// vocabulary with the controller package).
const NhcTimedOutAnnotation = "remediation.medik8s.io/nhc-timed-out"

// fencingCompletedPhase marks a remediation whose fencing is done (shared
// vocabulary with the controller package).
const fencingCompletedPhase = "Fencing-Completed"

var (
	nowayoutMetric = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "medik8s_watchdog_nowayout",
		Help: "1 when the watchdog device this agent uses is nowayout (can never be stopped once started), 0 when it can be stopped; unknown states read 1 (treated conservatively)",
	}, []string{"device"})
	armedMetric = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "medik8s_watchdog_armed",
		Help: "1 when this node's watchdog fencing is live (agent holds and pets the device), 0 otherwise",
	}, []string{"node"})
	nowayoutHoldMetric = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "medik8s_watchdog_nowayout_hold",
		Help: "1 when this node is in nowayout-hold: the armed nowayout watchdog could not be stopped, the agent pets it forever and fencing is suppressed; only a node reboot clears it",
	}, []string{"node"})
	disarmActiveMetric = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "medik8s_watchdog_disarm_active",
		Help: "1 while this node is in watchdog maintenance mode (fencing suppressed); alert when active for more than 24h",
	}, []string{"node"})
)

func init() {
	metrics.Registry.MustRegister(nowayoutMetric, armedMetric, nowayoutHoldMetric, disarmActiveMetric)
}

// Config configures the agent-side watchdog safety manager.
type Config struct {
	// NodeName is the name of the node this agent runs on.
	NodeName string
	// Namespace is the deployment namespace (config CR location).
	Namespace string
	// Watchdog is the agent's watchdog (nil when none could be created).
	Watchdog watchdog.Watchdog
	// Client reads/writes through the manager (node-scoped cache for
	// Nodes; SNRConfig and SelfNodeRemediation are cached normally).
	Client client.Client
	// Reader bypasses the cache (manager.GetAPIReader()); used so
	// reporting also works during manager shutdown.
	Reader client.Reader
	// Recorder emits events on the node and on the config CR.
	Recorder record.EventRecorder
	// Logger receives logs.
	Logger logr.Logger
	// Prober verifies disarms and probes nowayout during the startup
	// decision and lifecycle transitions. Defaults to a prober reading
	// the production paths; tests inject one bound to a fixture.
	Prober *watchdoginfo.Prober
}

// AgentConfig is the watchdog-relevant configuration read from the config
// CR, read at startup BEFORE any device is opened (an agent restarting
// while Disarmed stays disarmed) and re-read on every config change.
type AgentConfig struct {
	// Mode is spec.watchdogMode (normalized; absent = Armed).
	Mode watchdoginfo.Mode
	// NowayoutPolicy is spec.watchdogNowayoutPolicy (normalized; absent =
	// WarnAndArm).
	NowayoutPolicy watchdoginfo.NowayoutPolicy
	// DisarmPolicy is spec.watchdogDisarmPolicy (normalized; absent =
	// Block).
	DisarmPolicy watchdoginfo.DisarmPolicy
	// Generation is the config CR metadata.generation the values come
	// from (0 when the CR does not exist).
	Generation int64
}

// Manager owns the agent-side watchdog safety machinery: it wires the
// maintenance lifecycle to the watchdog, reports the per-node truth (node
// annotations, SNRWatchdogArmed condition, metrics, events), watches the
// config CR for mode changes, and exposes the fencing gate used by the
// rebooter and the remediation path.
type Manager struct {
	cfg        Config
	lifecycle  *watchdoginfo.Lifecycle
	log        logr.Logger
	safetyCtrl watchdog.SafetyController

	// reportSignal triggers an immediate (out-of-band) report.
	reportSignal chan struct{}
	// currentGeneration is the config generation this agent acts on; the
	// reporter echoes it into the node annotations so the controller's
	// rollup only counts generation-current reports.
	currentGeneration int64
	// lastState records the last reported state for transition events.
	lastState watchdoginfo.NodeState
	// lastReportedGeneration keeps event emission stable per generation.
	lastReportedGeneration int64

	// prober is the (injected or default) prober used for the startup
	// verification decision.
	prober *watchdoginfo.Prober
}

// New creates the manager and attaches the maintenance lifecycle to the
// watchdog (when one exists), applying the STARTUP configuration: the
// config CR is read by the caller BEFORE any device is opened (an agent
// restarting while Disarmed stays disarmed; a running nowayout device left
// by a previous agent is adopted into nowayout-hold). The manager must be
// wired with the agent's controller-runtime manager: SetupWithManager
// registers the config-CR watch and the runnable group (lifecycle +
// periodic reporter).
func New(cfg Config, startupConfig AgentConfig) *Manager {
	if cfg.Logger.GetSink() == nil {
		cfg.Logger = logr.Discard()
	}
	m := &Manager{
		cfg:          cfg,
		log:          cfg.Logger.WithName("watchdog-safety"),
		reportSignal: make(chan struct{}, 1),
	}

	if wd, ok := cfg.Watchdog.(watchdog.SafetyController); ok && cfg.Watchdog != nil {
		m.safetyCtrl = wd
	}

	m.currentGeneration = startupConfig.Generation

	if m.safetyCtrl != nil {
		prober := cfg.Prober
		if prober == nil {
			prober = watchdoginfo.NewProber()
		}
		m.prober = prober
		initialState, initiallyHeld := m.startupLifecycleState(startupConfig)
		m.lifecycle = m.safetyCtrl.AttachLifecycle(watchdoginfo.LifecycleConfig{
			Prober:        prober,
			Gate:          m.inFlightRemediationGate,
			InitialState:  initialState,
			InitiallyHeld: initiallyHeld,
			Logger:        m.log,
			OnChange:      func(watchdoginfo.StateChange) { m.triggerReport() },
		})
		// Seed the runtime policy and disarm-policy override.
		m.safetyCtrl.SetNowayoutPolicy(startupConfig.NowayoutPolicy)
		if m.lifecycle != nil {
			m.lifecycle.SetAllowWithWarning(startupConfig.DisarmPolicy == watchdoginfo.DisarmPolicyAllowWithWarning)
		}
	}
	return m
}

// startupLifecycleState derives the lifecycle's initial state AND the
// watchdog's startup mode from the startup config. It must run BEFORE the
// watchdog is started (the device is only opened at manager start).
//
//	mode=Disarmed:
//	  - nothing running (state==inactive) -> don't open the device at all
//	    (disarm never self-heals into re-arm);
//	  - device still running (state==active, or state unknown and nowayout
//	    true) -> adopt it into nowayout-hold: open + pet forever (a running
//	    nowayout device reboots the node if unpetted; holding it with the
//	    trigger suppressed is the only way to keep the node up).
//	mode=Armed (default):
//	  - normal open + arm; the nowayout policy gate applies inside the
//	    watchdog's start (Refuse leaves the device closed, status
//	    UnarmedBlocked).
func (m *Manager) startupLifecycleState(startupConfig AgentConfig) (watchdoginfo.NodeState, bool) {
	if m.cfg.Watchdog == nil {
		return watchdoginfo.NodeStateUnknown, false
	}

	if startupConfig.Mode == watchdoginfo.ModeDisarmed {
		devicePath := m.safetyCtrl.DevicePath()
		verification := m.prober.VerifyDisarmed(devicePath)
		nowayout := m.cfg.Watchdog.Nowayout()
		m.log.Info("startup with watchdogMode=Disarmed: verified device state",
			"device", devicePath, "verification", verification.String(), "nowayout", nowayout)

		if verification == watchdoginfo.DisarmStillActive ||
			(verification == watchdoginfo.DisarmUnknown && nowayout == watchdoginfo.NowayoutTrue) {
			// A device is (or may be) still running and can not be
			// stopped: adopt it into nowayout-hold.
			m.safetyCtrl.SetStartupHoldAdoption()
			return watchdoginfo.NodeStateNowayoutHold, true
		}
		// Nothing needs petting: stay disarmed, never open the device.
		m.safetyCtrl.SetStartupDisarmed()
		return watchdoginfo.NodeStateDisarmed, false
	}

	// mode=Armed: normal startup. If the policy refuses, the watchdog's
	// start leaves the device closed (UnarmedBlocked) - disarm requests
	// are trivially satisfied, the software-reboot fallback keeps reboot
	// capability, and a re-arm re-checks the policy.
	if !startupConfig.NowayoutPolicy.AllowsArming(m.cfg.Watchdog.Nowayout()) {
		return watchdoginfo.NodeStateUnarmedBlocked, false
	}
	return watchdoginfo.NodeStateArmed, false
}

// Lifecycle exposes the maintenance lifecycle (nil when no watchdog).
func (m *Manager) Lifecycle() *watchdoginfo.Lifecycle { return m.lifecycle }

// FencingAllowed reports whether self-initiated fencing may run. It is the
// gate the rebooter and the remediation path consult: while maintenance
// mode is active (watchdogMode=Disarmed) no self-initiated reboot of any
// kind happens. With no lifecycle, fencing is always allowed - the
// software-reboot fallback must keep working.
func (m *Manager) FencingAllowed() bool {
	if m.lifecycle != nil {
		return !m.lifecycle.MaintenanceMode()
	}
	if m.safetyCtrl != nil {
		return m.safetyCtrl.FencingAllowed()
	}
	return true
}

// ReadConfig reads the watchdog-relevant configuration from the config CR.
// A missing CR (or a transient read error) yields the defaults: absent =
// current behavior (Armed, WarnAndArm, Block). The caller is expected to
// use a cache-bypassing reader (manager.GetAPIReader()) so this also works
// before the manager started.
func ReadConfig(reader client.Reader, namespace string) AgentConfig {
	config := &v1alpha1.SelfNodeRemediationConfig{}
	key := types.NamespacedName{Namespace: namespace, Name: v1alpha1.ConfigCRName}
	logger := logr.Discard()
	if err := reader.Get(context.Background(), key, config); err != nil {
		if !apierrors.IsNotFound(err) {
			logger.Error(err, "failed to read the config CR; using watchdog defaults (absent = current behavior)")
		}
		return AgentConfig{
			Mode:           watchdoginfo.ModeArmed,
			NowayoutPolicy: watchdoginfo.PolicyWarnAndArm,
			DisarmPolicy:   watchdoginfo.DisarmPolicyBlock,
		}
	}

	return AgentConfig{
		Mode:           watchdoginfo.Mode(config.Spec.GetWatchdogMode()),
		NowayoutPolicy: watchdoginfo.NowayoutPolicy(config.Spec.GetWatchdogNowayoutPolicy()),
		DisarmPolicy:   watchdoginfo.DisarmPolicy(config.Spec.GetWatchdogDisarmPolicy()),
		Generation:     config.Generation,
	}
}

// ReadConfig reads the watchdog-relevant configuration from the config CR
// (see the package-level ReadConfig).
func (m *Manager) ReadConfig(ctx context.Context) AgentConfig {
	return ReadConfig(m.cfg.Reader, m.cfg.Namespace)
}

// ApplyConfig pushes a (newly read or startup) configuration into the
// watchdog and lifecycle: the arming policy gates future (re-)arms, the
// mode drives the lifecycle, and the disarm policy configures the gate
// override. It also triggers an immediate report so the rollup advances
// with the new generation right away.
func (m *Manager) ApplyConfig(config AgentConfig) {
	if m.safetyCtrl != nil {
		m.safetyCtrl.SetNowayoutPolicy(config.NowayoutPolicy)
	}
	if m.lifecycle != nil {
		m.lifecycle.SetAllowWithWarning(config.DisarmPolicy == watchdoginfo.DisarmPolicyAllowWithWarning)
		m.lifecycle.SetDesired(config.Mode)
	}
	m.currentGeneration = config.Generation
	m.triggerReport()
}

// inFlightRemediationGate is the agent-side disarm gate: it lists
// non-terminal SelfNodeRemediation CRs targeting this node. Gating here
// (not in the controller) closes the TOCTOU window: the maintenance flag is
// set right after the gate passes, before the magic close, so a remediation
// arriving in the same millisecond cannot fire.
func (m *Manager) inFlightRemediationGate(ctx context.Context) (bool, []string, error) {
	snrs := &v1alpha1.SelfNodeRemediationList{}
	if err := m.cfg.Client.List(ctx, snrs, client.InNamespace(m.cfg.Namespace)); err != nil {
		return false, nil, fmt.Errorf("failed to list SelfNodeRemediation CRs: %w", err)
	}

	blockers := []string{}
	for i := range snrs.Items {
		snr := &snrs.Items[i]
		if snr.GetDeletionTimestamp() != nil {
			continue
		}
		if _, timedOut := snr.GetAnnotations()[NhcTimedOutAnnotation]; timedOut {
			continue
		}
		if snr.Status.Phase != nil && *snr.Status.Phase == fencingCompletedPhase {
			continue
		}
		if !m.snrTargetsMyNode(snr) {
			continue
		}
		blockers = append(blockers, client.ObjectKeyFromObject(snr).String())
	}
	if len(blockers) == 0 {
		return false, nil, nil
	}
	return true, blockers, nil
}

// snrTargetsMyNode checks whether a SelfNodeRemediation CR targets this
// agent's node: via the node-name annotation (NHC) or, as fallback, the CR
// name.
func (m *Manager) snrTargetsMyNode(snr *v1alpha1.SelfNodeRemediation) bool {
	if nodeName, ok := snr.GetAnnotations()["remediation.medik8s.io/node-name"]; ok {
		return nodeName == m.cfg.NodeName
	}
	return snr.GetName() == m.cfg.NodeName
}

// triggerReport requests an immediate report (non-blocking, coalesced).
func (m *Manager) triggerReport() {
	select {
	case m.reportSignal <- struct{}{}:
	default:
	}
}

// currentState derives the NodeState to report. With a lifecycle attached
// it is the lifecycle state (cross-checked against a malfunctioning
// watchdog); without one (no watchdog, or fakes in tests) it falls back to
// the watchdog status vocabulary.
func (m *Manager) currentState() watchdoginfo.NodeState {
	if m.cfg.Watchdog != nil && m.cfg.Watchdog.Status() == watchdog.Malfunction {
		// The watchdog could not be opened (or failed while running):
		// the state cannot be determined. Never report success.
		return watchdoginfo.NodeStateUnknown
	}
	if m.lifecycle != nil {
		return m.lifecycle.State()
	}
	if m.cfg.Watchdog == nil {
		return watchdoginfo.NodeStateUnknown
	}
	switch m.cfg.Watchdog.Status() {
	case watchdog.Armed:
		return watchdoginfo.NodeStateArmed
	case watchdog.UnarmedBlocked:
		return watchdoginfo.NodeStateUnarmedBlocked
	default:
		return watchdoginfo.NodeStateUnknown
	}
}

// currentNowayout returns the nowayout finding to report.
func (m *Manager) currentNowayout() watchdoginfo.NowayoutValue {
	if m.cfg.Watchdog == nil {
		return watchdoginfo.NowayoutUnknown
	}
	return m.cfg.Watchdog.Nowayout()
}

// currentBlockers returns the disarm blockers (nil when none).
func (m *Manager) currentBlockers() []string {
	if m.lifecycle == nil {
		return nil
	}
	return m.lifecycle.Blockers()
}

// currentDevicePath returns the resolved device path ("" when none).
func (m *Manager) currentDevicePath() string {
	if m.cfg.Watchdog == nil {
		return ""
	}
	return m.cfg.Watchdog.DevicePath()
}

// stateCondition maps the node state to the SNRWatchdogArmed condition.
func stateCondition(state watchdoginfo.NodeState) (corev1.ConditionStatus, string, string) {
	switch state {
	case watchdoginfo.NodeStateArmed:
		return corev1.ConditionTrue, ReasonArmed,
			"agent holds and pets the watchdog; fencing is live"
	case watchdoginfo.NodeStateDisarmed:
		return corev1.ConditionFalse, ReasonDisarmedByConfig,
			"watchdogMode=Disarmed; agent running, detection active, fencing suppressed"
	case watchdoginfo.NodeStateNowayoutHold:
		return corev1.ConditionFalse, ReasonNowayoutHold,
			"armed nowayout watchdog could not be stopped: agent pets it forever, fencing suppressed; NOT a disarm - plan a controlled node reboot"
	case watchdoginfo.NodeStateUnarmedBlocked:
		return corev1.ConditionFalse, ReasonUnarmedBlocked,
			"nowayout watchdog detected and watchdogNowayoutPolicy=Refuse; node runs without watchdog fencing by design (software-reboot fallback per isSoftwareRebootEnabled)"
	default:
		return corev1.ConditionUnknown, ReasonDeviceHeld,
			"watchdog state cannot be determined; treat fencing state as unknown for this node"
	}
}

// ensure the metrics vars are kept (lint).
var _ = nowayoutMetric
var _ = armedMetric
var _ = nowayoutHoldMetric
var _ = disarmActiveMetric
var _ = metav1.Now
