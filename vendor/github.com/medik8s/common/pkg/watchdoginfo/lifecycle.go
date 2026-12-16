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

package watchdoginfo

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-logr/logr"
)

// Device abstracts the watchdog device operations the maintenance lifecycle
// needs. The operators' watchdog wrappers implement it via a small adapter;
// unit tests use the FakeDevice in this package.
//
// Implementations must be safe for use from the lifecycle's single
// goroutine (transitions) — they are never called concurrently.
type Device interface {
	// Arm opens the device and starts the reboot countdown (the holder
	// must then pet it). On re-arm after a disarm it restarts petting
	// (the operator's own feed loop is expected to resume with it).
	Arm() error
	// MagicClose writes the magic close character 'V' and closes the
	// device handle, requesting the kernel to stop the device. On a
	// nowayout device this "succeeds" while the device keeps running —
	// which is exactly why verification is mandatory afterwards.
	MagicClose() error
	// Pet feeds an open device, resetting the reboot countdown.
	Pet() error
	// PetInterval returns how often the device must be petted (a third
	// of the watchdog timeout is customary).
	PetInterval() time.Duration
}

// Gate reports whether a disarm must be deferred because remediation work
// is in flight on the node. It is called from the lifecycle goroutine
// immediately BEFORE the magic close (agent-side gating: the controller only
// aggregates, which closes the TOCTOU window). Implementations list the
// non-terminal remediation CRs that hold the disarm back. A gate error is
// treated as "blocked": never close the device when unsure.
type Gate func(ctx context.Context) (blocked bool, blockers []string, err error)

// LifecycleConfig configures a Lifecycle.
type LifecycleConfig struct {
	// Device is the watchdog device adapter. Required.
	Device Device
	// DevicePath is the device node path (used for sysfs verification).
	DevicePath string
	// Prober verifies disarms and probes nowayout. When nil, a default
	// prober is used; verification then reports unknown on hosts without
	// readable sysfs, and the fail-safe paths apply.
	Prober *Prober
	// Gate is the in-flight remediation gate. When nil, disarms are never
	// gated.
	Gate Gate
	// AllowWithWarning implements watchdogDisarmPolicy:
	// AllowWithWarning — the gate is skipped. Block (the default) is a
	// non-nil Gate that is honored.
	AllowWithWarning bool
	// InitialState is the state the lifecycle starts in (the operator
	// arms — or declines to arm — before constructing the lifecycle).
	InitialState NodeState
	// InitiallyHeld marks that the lifecycle already holds an open,
	// running device in the InitialState (agent restart adopting a
	// nowayout device that a previous agent left in nowayout-hold: it
	// must be petted forever, so the lifecycle's hold loop owns it from
	// the start). Only meaningful with InitialState NowayoutHold or
	// Unknown.
	InitiallyHeld bool
	// InitialNowayout is the nowayout probe result observed while arming.
	InitialNowayout NowayoutValue
	// RetryInterval is how often a blocked or failed transition is
	// retried while the desired mode differs from the actual state.
	// Defaults to 15s.
	RetryInterval time.Duration
	// Logger receives transition logs.
	Logger logr.Logger
	// OnChange, when set, is called (from the lifecycle goroutine) on
	// every state or blocker change, so the operator can update node
	// annotations, conditions, events and metrics.
	OnChange func(StateChange)
}

// StateChange describes a lifecycle state transition, for reporting.
type StateChange struct {
	// From and To are the transition endpoints.
	From NodeState
	To   NodeState
	// Nowayout is the latest per-device nowayout finding (or
	// NowayoutUnknown before the first probe).
	Nowayout NowayoutValue
	// Verification is the post-close sysfs verification result of the
	// most recent disarm attempt (DisarmUnknown when none happened).
	Verification DisarmVerification
	// BlockedBy names the remediation CRs currently holding a disarm
	// back (empty when not blocked).
	BlockedBy []string
	// Err is set when a transition attempt failed; the lifecycle keeps
	// retrying while the desired mode differs.
	Err error
}

// Lifecycle implements the maintenance-mode ("live disarm") contract:
//
//   - All transitions are owned by a single goroutine (Run), so there is no
//     window in which a remediation can trigger mid-transition.
//   - The maintenance flag is set BEFORE the magic close and only cleared
//     after a successful (re)arm. The agent's fencing decision point reads
//     MaintenanceMode() atomically: from the moment the flag is set, no
//     self-initiated reboot of any kind happens — so a remediation CR
//     arriving in the same millisecond as the close cannot fire.
//   - A disarm only counts when sysfs verifies the device stopped
//     (state == "inactive"); a device that is still active afterwards enters
//     nowayout-hold: the agent reopens it and pets it forever, suppressing
//     fencing. Verification failure is fail-safe: unless nowayout is
//     definitively false, the agent keeps petting so an actually-running
//     device cannot reboot the node unexpectedly, while reporting state
//     unknown (which never counts as disarmed).
//   - Re-arm is allowed any time and only restores fencing (it never
//     interrupts in-flight work).
//   - The lifecycle never self-heals into re-arm: on agent restart the
//     operator must read the config CR BEFORE opening any device and start
//     the lifecycle in the matching state (disarmed stays disarmed).
type Lifecycle struct {
	config LifecycleConfig

	// maintenance is the fencing suppression flag. It is read by the
	// operator's fencing decision point (atomic) and written only by the
	// lifecycle goroutine, before the magic close and after a re-arm.
	maintenance atomic.Bool

	// allowOverride implements watchdogDisarmPolicy:AllowWithWarning
	// (gate bypass). It is updated from other goroutines (config watch),
	// hence atomic; the constructor seeds it from the config.
	allowOverride atomic.Bool

	mutex    sync.Mutex // guards the fields below
	state    NodeState
	nowayout NowayoutValue
	blockers []string
	lastErr  error
	verif    DisarmVerification
	desired  Mode
	// held reports whether the lifecycle itself holds the device open
	// (true after arming/reopening for hold or fail-safe petting, false
	// after a magic close). While armed, the operator's own feed loop
	// pets; the lifecycle pets only when it holds the device.
	held bool
	wake chan struct{}
}

// NewLifecycle creates a lifecycle in the given initial state. The caller
// retains responsibility for arming (or declining to arm) the device before
// Run is started; the lifecycle takes over all runtime transitions.
func NewLifecycle(config LifecycleConfig) *Lifecycle {
	if config.Prober == nil {
		config.Prober = NewProber()
	}
	if config.RetryInterval <= 0 {
		config.RetryInterval = 15 * time.Second
	}
	if config.Logger.GetSink() == nil {
		config.Logger = logr.Discard()
	}
	initial := config.InitialState
	if initial == "" {
		initial = NodeStateUnknown
	}
	nowayout := config.InitialNowayout
	if nowayout == "" {
		nowayout = NowayoutUnknown
	}
	l := &Lifecycle{
		config:   config,
		state:    initial,
		nowayout: nowayout,
		desired:  ModeArmed,
		held:     config.InitiallyHeld && initial != NodeStateArmed,
		wake:     make(chan struct{}, 1),
	}
	l.allowOverride.Store(config.AllowWithWarning)
	// Starting in a maintenance state (agent restarted while the config CR
	// says Disarmed, or the device could not be verified) means fencing is
	// suppressed from the start: never self-heal into re-arm. An
	// unarmed-blocked node is NOT maintenance: it deliberately runs
	// without a watchdog (nowayout + Refuse), and the operator's
	// software-reboot fallback (where it exists) must stay live.
	if initial != NodeStateArmed && initial != NodeStateUnarmedBlocked {
		l.maintenance.Store(true)
	}
	return l
}

// SetAllowWithWarning updates the disarm-policy override (spec.
// watchdogDisarmPolicy: AllowWithWarning) at runtime, e.g. from a config
// watch. It is race-safe and takes effect on the next disarm attempt.
func (l *Lifecycle) SetAllowWithWarning(allow bool) {
	l.allowOverride.Store(allow)
}

// allowWithWarning reports the effective override state.
func (l *Lifecycle) allowWithWarning() bool {
	return l.allowOverride.Load()
} // Run owns the single lifecycle goroutine: it processes mode requests,
// retries blocked or failed transitions, and pets the device while in
// nowayout-hold or unknown (fail-safe) states. Run blocks until ctx is
// done.
//
// While armed, the operator's own feed loop pets the device; the lifecycle
// pets only in the hold/unknown states, where the operator's loop has
// already been stopped by the magic close.
func (l *Lifecycle) Run(ctx context.Context) error {
	log := l.config.Logger.WithName("watchdoginfo").WithValues("device", l.config.DevicePath)
	log.Info("watchdog lifecycle owner started", "state", l.State())

	petInterval := l.config.Device.PetInterval()
	if petInterval <= 0 {
		petInterval = 20 * time.Second
	}
	petTicker := time.NewTicker(petInterval)
	defer petTicker.Stop()
	retryTicker := time.NewTicker(l.config.RetryInterval)
	defer retryTicker.Stop()

	for {
		l.reconcile(ctx, log)

		select {
		case <-ctx.Done():
			log.Info("watchdog lifecycle owner stopped", "state", l.State())
			return nil
		case <-l.wake:
		case <-retryTicker.C:
		case <-petTicker.C:
			l.petIfHeld(log)
		}
	}
}

// SetDesired requests a mode change. It is safe to call from any goroutine;
// the transition itself happens on the lifecycle goroutine. Setting the
// current desired mode again is a no-op unless a transition is still
// outstanding (retried automatically anyway).
func (l *Lifecycle) SetDesired(mode Mode) {
	l.mutex.Lock()
	if l.desired == mode {
		l.mutex.Unlock()
		return
	}
	l.desired = mode
	l.mutex.Unlock()
	l.wakeLoop()
}

// State returns the current lifecycle state (thread-safe).
func (l *Lifecycle) State() NodeState {
	l.mutex.Lock()
	defer l.mutex.Unlock()
	return l.state
}

// Nowayout returns the latest per-device nowayout finding (thread-safe).
func (l *Lifecycle) Nowayout() NowayoutValue {
	l.mutex.Lock()
	defer l.mutex.Unlock()
	return l.nowayout
}

// Blockers returns the remediation CRs currently holding a disarm back
// (thread-safe; nil when not blocked).
func (l *Lifecycle) Blockers() []string {
	l.mutex.Lock()
	defer l.mutex.Unlock()
	return append([]string(nil), l.blockers...)
}

// MaintenanceMode reports whether self-initiated fencing must be suppressed
// (watchdog stop-petting AND software reboot). It is atomic and is read by
// the agent's fencing decision point.
//
// It is true from the moment a disarm transition passes its gate (BEFORE the
// magic close) until a re-arm has (re)opened the device. A requested disarm
// that is still gated or queued does NOT suppress fencing yet: the node is
// still armed and remediation is still allowed to run.
func (l *Lifecycle) MaintenanceMode() bool {
	return l.maintenance.Load()
}

// wakeLoop nudges the run loop without blocking the caller.
func (l *Lifecycle) wakeLoop() {
	select {
	case l.wake <- struct{}{}:
	default:
	}
}

// reconcile drives the state towards the desired mode.
func (l *Lifecycle) reconcile(ctx context.Context, log logr.Logger) {
	desired := func() Mode {
		l.mutex.Lock()
		defer l.mutex.Unlock()
		return l.desired
	}()

	state := l.State()

	switch desired {
	case ModeDisarmed:
		switch state {
		case NodeStateArmed:
			l.disarm(ctx, log)
		case NodeStateDisarmed, NodeStateNowayoutHold, NodeStateUnknown:
			// Already in maintenance (or hold): nothing to do.
		case NodeStateUnarmedBlocked:
			// Nothing was ever armed (policy refused): disarm requests
			// are trivially satisfied.
		}
	case ModeArmed:
		switch state {
		case NodeStateDisarmed, NodeStateNowayoutHold, NodeStateUnknown, NodeStateUnarmedBlocked:
			l.reArm(log)
		case NodeStateArmed:
			// Already armed: nothing to do.
		}
	}
}

// disarm performs one disarm transition attempt. Ordering is the contract:
// gate -> set maintenance flag -> magic close -> verify -> hold-or-disarmed.
func (l *Lifecycle) disarm(ctx context.Context, log logr.Logger) {
	from := l.State()

	// 1. In-flight gating, agent-side, BEFORE the magic close. The
	// controller only aggregates; gating here closes the TOCTOU window
	// because the flag below is set before the close.
	if l.config.Gate != nil && !l.allowWithWarning() {
		blocked, blockers, err := l.config.Gate(ctx)
		if err != nil {
			// Unsure => blocked. Never close the device when the
			// gate cannot answer.
			blockers = []string{fmt.Sprintf("gate error: %v", err)}
			blocked = true
		}
		if blocked {
			if l.setBlockers(blockers) {
				log.Info("disarm deferred: in-flight remediation", "blockers", blockers)
				l.notify(StateChange{
					From:         from,
					To:           NodeStateArmed,
					Nowayout:     l.Nowayout(),
					BlockedBy:    blockers,
					Verification: DisarmUnknown,
				})
			}
			return
		}
		l.setBlockers(nil)
	}

	// 2. Set the maintenance flag BEFORE the magic close: from this point
	// on, the fencing decision point is suppressed, so a remediation CR
	// arriving in the same millisecond as the close cannot fire.
	l.maintenance.Store(true)

	// 3. Magic close.
	if err := l.config.Device.MagicClose(); err != nil {
		// The device is most likely still held and running: keep
		// maintenance ON (the admin asked for maintenance; an
		// unplanned self-fence now would be exactly the failure this
		// design exists to prevent) and stay armed. The transition is
		// retried while the desired mode differs.
		l.setErr(err, NodeStateArmed, log, from)
		return
	}
	l.setHeld(false)

	// 4. Verify via sysfs — close(2) alone is never evidence. The same
	// read doubles as the authoritative nowayout-hold detector.
	verification := l.config.Prober.VerifyDisarmed(l.config.DevicePath)
	probe := l.config.Prober.ProbeNowayout(l.config.DevicePath)

	l.mutex.Lock()
	l.verif = verification
	l.nowayout = probe.Value
	l.mutex.Unlock()

	to := NodeStateDisarmed
	switch verification {
	case DisarmVerified:
		// Positive node-level evidence: the device actually stopped.
	case DisarmStillActive:
		// The device could not be stopped => nowayout-hold. Reopen
		// and pet forever so the node cannot reboot unexpectedly.
		to = NodeStateNowayoutHold
		if err := l.config.Device.Arm(); err != nil {
			// Someone else holds the device (EBUSY, e.g. the other
			// operator's agent accidentally co-located): never
			// duel for it — report unknown and let the holder keep
			// petting.
			log.Error(err, "nowayout device could not be reopened for hold petting")
			to = NodeStateUnknown
		} else {
			l.setHeld(true)
		}
	case DisarmUnknown:
		switch probe.Value {
		case NowayoutTrue:
			// Definitive: the device is nowayout, the close could
			// not stop it. Hold it.
			to = NodeStateNowayoutHold
			if err := l.config.Device.Arm(); err != nil {
				log.Error(err, "nowayout device could not be reopened for hold petting")
				to = NodeStateUnknown
			} else {
				l.setHeld(true)
			}
		case NowayoutFalse:
			// Kernel guarantee: a core-registered nowayout=0 device
			// is stopped by the magic close. Do NOT reopen (that
			// would re-arm it). The verification gap is reported
			// honestly: unknown never counts as disarmed.
			to = NodeStateUnknown
		default:
			// Unverifiable on both axes. Fail-safe: keep petting
			// so an actually-running device cannot reboot the node
			// mid-maintenance, while reporting unknown (which
			// never counts as disarmed). Reopening an
			// actually-stopped device re-arms it — the lesser evil
			// compared to an unplanned reboot, and visible in
			// reports.
			to = NodeStateUnknown
			if err := l.config.Device.Arm(); err != nil {
				log.Error(err, "unverifiable device could not be reopened for fail-safe petting")
			} else {
				l.setHeld(true)
			}
		}
	}

	l.applyState(to, nil, log, from)
	log.Info("disarm transition complete", "from", from, "to", to,
		"verification", verification.String(), "nowayout", probe.Value)
}

// reArm restores fencing: (re)open the device FIRST, and only clear the
// maintenance flag once the device is actually held (a suppressed-while-
// armed window is safe; a live-while-unheld window is not). Re-arming never
// interrupts in-flight work — in maintenance mode remediation is deferred,
// so nothing is in flight to interrupt.
func (l *Lifecycle) reArm(log logr.Logger) {
	from := l.State()
	held := func() bool {
		l.mutex.Lock()
		defer l.mutex.Unlock()
		return l.held
	}()

	if !held {
		// The device is closed (clean disarm, or an unknown-verification
		// path that deliberately did not reopen): (re)open it.
		if err := l.config.Device.Arm(); err != nil {
			// Cannot re-open: stay in the current state, keep
			// maintenance ON, retry while the desired mode differs.
			l.setErr(err, from, log, from)
			return
		}
		l.setHeld(true)
	}
	// In hold/fail-safe states the lifecycle already holds the device and
	// has been petting it: re-arm restores the fencing trigger only. The
	// device remains nowayout (reported via the nowayout finding; only a
	// node reboot clears that).

	// Device held: restore the trigger.
	l.maintenance.Store(false)
	l.applyState(NodeStateArmed, nil, log, from)
	log.Info("re-arm transition complete", "from", from, "to", NodeStateArmed)
}

// petIfHeld pets the device while the lifecycle itself holds it (hold and
// fail-safe states). While armed, the operator's own feed loop pets instead.
func (l *Lifecycle) petIfHeld(log logr.Logger) {
	l.mutex.Lock()
	state := l.state
	held := l.held
	l.mutex.Unlock()

	if !held {
		return
	}
	switch state {
	case NodeStateNowayoutHold, NodeStateUnknown:
		if err := l.config.Device.Pet(); err != nil {
			// Keep trying: stopping is not an option in hold — a
			// nowayout device reboots the node if unpetted.
			log.Error(err, "failed to pet held watchdog")
		}
	}
}

// setHeld records whether the lifecycle itself holds the device open.
func (l *Lifecycle) setHeld(held bool) {
	l.mutex.Lock()
	defer l.mutex.Unlock()
	l.held = held
}

// setErr records a failed transition attempt and notifies the operator.
func (l *Lifecycle) setErr(err error, state NodeState, log logr.Logger, from NodeState) {
	l.mutex.Lock()
	l.lastErr = err
	l.mutex.Unlock()
	log.Error(err, "watchdog lifecycle transition failed; will retry", "state", state)
	l.notify(StateChange{
		From:     from,
		To:       state,
		Nowayout: l.Nowayout(),
		Err:      err,
	})
}

// setBlockers updates the blocker list and reports whether it changed.
func (l *Lifecycle) setBlockers(blockers []string) bool {
	l.mutex.Lock()
	defer l.mutex.Unlock()
	changed := fmt.Sprint(l.blockers) != fmt.Sprint(blockers)
	l.blockers = blockers
	return changed
}

// applyState commits a new state and notifies.
func (l *Lifecycle) applyState(to NodeState, err error, log logr.Logger, from NodeState) {
	l.mutex.Lock()
	l.state = to
	if err == nil {
		l.lastErr = nil
	}
	if to != NodeStateArmed {
		l.blockers = nil
	}
	l.mutex.Unlock()
	l.notify(StateChange{
		From:     from,
		To:       to,
		Nowayout: l.Nowayout(),
		Err:      err,
	})
}

// notify delivers a state change to the operator's callback, best effort.
func (l *Lifecycle) notify(change StateChange) {
	l.mutex.Lock()
	change.Nowayout = l.nowayout
	change.Verification = l.verif
	change.BlockedBy = append([]string(nil), l.blockers...)
	l.mutex.Unlock()
	if l.config.OnChange != nil {
		// Called from the lifecycle goroutine only.
		l.config.OnChange(change)
	}
}
