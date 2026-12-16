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

package watchdog

import (
	"context"
	"time"

	"github.com/go-logr/logr"
	"github.com/medik8s/common/pkg/watchdoginfo"
)

// UnarmedBlocked is a watchdog status for a node that runs without watchdog
// fencing by design: nowayout was detected while the arming policy was
// Refuse, so the agent deliberately did not open the device. The node keeps
// reboot capability through the existing software-reboot fallback.
const UnarmedBlocked watchdogStatus = Malfunction + 1

// SafetyInfo carries the read-only watchdog safety findings collected while
// resolving the device, before it is opened. Exported so the agent-side
// wiring (and its tests) can construct fakes carrying probe results.
type SafetyInfo struct {
	// DevicePath is the resolved device node path (after the softdog
	// fallback), the path all probes and verification refer to.
	DevicePath string
	// NowayoutProbe is the sysfs-authoritative nowayout finding.
	NowayoutProbe watchdoginfo.Nowayout
}

// Nowayout returns the probed effective nowayout state of the device the
// watchdog holds (watchdoginfo.NowayoutUnknown when it could not be
// probed). The probe is read-only and never opened the device.
func (swd *synchronizedWatchdog) Nowayout() watchdoginfo.NowayoutValue {
	swd.mutex.Lock()
	defer swd.mutex.Unlock()
	if swd.safety == nil {
		return watchdoginfo.NowayoutUnknown
	}
	return swd.safety.NowayoutProbe.Value
}

// NowayoutDiagnostics returns the diagnostics collected alongside the
// nowayout probe (driver, module parameter, core default, kernel command
// line), for events and log messages.
func (swd *synchronizedWatchdog) NowayoutDiagnostics() watchdoginfo.Diagnostics {
	swd.mutex.Lock()
	defer swd.mutex.Unlock()
	if swd.safety == nil {
		return watchdoginfo.Diagnostics{}
	}
	return swd.safety.NowayoutProbe.Diagnostics
}

// DevicePath returns the resolved device node path the watchdog uses (the
// probe/verification target), or the empty string for fakes.
func (swd *synchronizedWatchdog) DevicePath() string {
	swd.mutex.Lock()
	defer swd.mutex.Unlock()
	if swd.safety == nil {
		return ""
	}
	return swd.safety.DevicePath
}

// SetNowayoutPolicy sets the arming gate policy (spec.watchdogNowayoutPolicy,
// normalized). It must be called before Start. The probe result it acts on
// was collected while resolving the device, before opening it.
func (swd *synchronizedWatchdog) SetNowayoutPolicy(policy watchdoginfo.NowayoutPolicy) {
	swd.mutex.Lock()
	defer swd.mutex.Unlock()
	swd.nowayoutPolicy = policy
}

// startupMode controls what the watchdog does when the manager starts it.
// It must be set before Start. The zero value (startupNormal) is today's
// behavior: open the device, arm it (subject to the nowayout policy gate)
// and start feeding.
type startupMode uint8

const (
	// startupNormal opens and arms the device (policy gate applies).
	startupNormal startupMode = iota
	// startupDisarmed does not open the device at all: the config CR said
	// watchdogMode=Disarmed at startup and no running device needs
	// adopting. An agent restarting while Disarmed stays disarmed.
	startupDisarmed
	// startupHoldAdoption opens the device and feeds it WITHOUT arming
	// the trigger: a nowayout device left running by a previous agent
	// (nowayout-hold) must be petted forever or the node reboots. The
	// nowayout policy gate is skipped — this is not arming for fencing,
	// the maintenance flag suppresses the trigger.
	startupHoldAdoption
)

// SetStartupDisarmed makes the watchdog skip opening the device at startup
// (watchdogMode=Disarmed on agent start; nothing to adopt). Must be called
// before Start.
func (swd *synchronizedWatchdog) SetStartupDisarmed() {
	swd.mutex.Lock()
	defer swd.mutex.Unlock()
	swd.startup = startupDisarmed
}

// SetStartupHoldAdoption makes the watchdog open and feed the device at
// startup without arming the trigger (adopting a running nowayout device
// left behind by a previous agent). Must be called before Start.
func (swd *synchronizedWatchdog) SetStartupHoldAdoption() {
	swd.mutex.Lock()
	defer swd.mutex.Unlock()
	swd.startup = startupHoldAdoption
}

// FencingAllowed reports whether self-initiated fencing may run. Fencing is
// suppressed while the maintenance lifecycle is in maintenance mode
// (watchdogMode=Disarmed): no watchdog stop-petting, no software reboot.
// It is read by the fencing decision point (rebooter) atomically.
func (swd *synchronizedWatchdog) FencingAllowed() bool {
	swd.mutex.Lock()
	lifecycle := swd.lifecycle
	swd.mutex.Unlock()
	if lifecycle == nil {
		return true
	}
	return !lifecycle.MaintenanceMode()
}

// AttachLifecycle wires the common maintenance-mode lifecycle
// (pkg/watchdoginfo) to this watchdog and returns it. The lifecycle owns
// all runtime disarm/re-arm transitions in a single goroutine; the
// watchdog's own Stop() (the fencing action) is suppressed while the
// lifecycle is in maintenance mode. Must be called before Start. When no
// lifecycle is attached the watchdog behaves exactly as before.
func (swd *synchronizedWatchdog) AttachLifecycle(cfg watchdoginfo.LifecycleConfig) *watchdoginfo.Lifecycle {
	swd.mutex.Lock()
	defer swd.mutex.Unlock()

	cfg.Device = &lifecycleAdapter{swd: swd}
	if cfg.DevicePath == "" && swd.safety != nil {
		cfg.DevicePath = swd.safety.DevicePath
	}
	if cfg.InitialNowayout == "" && swd.safety != nil {
		cfg.InitialNowayout = swd.safety.NowayoutProbe.Value
	}

	lifecycle := watchdoginfo.NewLifecycle(cfg)
	swd.lifecycle = lifecycle
	return lifecycle
}

// Lifecycle returns the attached maintenance lifecycle (nil when none).
func (swd *synchronizedWatchdog) Lifecycle() *watchdoginfo.Lifecycle {
	swd.mutex.Lock()
	defer swd.mutex.Unlock()
	return swd.lifecycle
}

// lifecycleAdapter implements watchdoginfo.Device on top of the
// synchronizedWatchdog's implementation-specific methods. It is only called
// from the lifecycle goroutine.
type lifecycleAdapter struct {
	swd *synchronizedWatchdog
}

// Arm (re)opens the device and resumes the synchronizedWatchdog's own feed
// loop. The arming policy is re-checked: a re-arm under a still-refusing
// policy must not silently open a nowayout device.
func (a *lifecycleAdapter) Arm() error {
	swd := a.swd
	swd.mutex.Lock()
	policy := swd.nowayoutPolicy
	nowayout := watchdoginfo.NowayoutUnknown
	if swd.safety != nil {
		nowayout = swd.safety.NowayoutProbe.Value
	}
	swd.mutex.Unlock()

	if !policy.AllowsArming(nowayout) {
		return &ArmingRefusedError{Policy: policy, Nowayout: nowayout}
	}

	// Re-probe before every open: the caller is about to open the device
	// and the result must never be a cached discovery (module parameters
	// can change, devices can be replaced).
	if prober := a.prober(); prober != nil && swd.DevicePath() != "" {
		if probe := prober.ProbeNowayout(swd.DevicePath()); probe.Value != nowayout {
			swd.mutex.Lock()
			if swd.safety != nil {
				swd.safety.NowayoutProbe = probe
			}
			swd.mutex.Unlock()
			nowayout = probe.Value
			if !policy.AllowsArming(nowayout) {
				return &ArmingRefusedError{Policy: policy, Nowayout: nowayout}
			}
		}
	}

	swd.mutex.Lock()
	defer swd.mutex.Unlock()
	timeout, err := swd.impl.start()
	if err != nil {
		return err
	}
	swd.timeout = *timeout
	if swd.status != Armed {
		swd.startFeeding()
		swd.status = Armed
		swd.log.Info("watchdog re-armed by maintenance lifecycle")
	}
	return nil
}

// MagicClose stops the synchronizedWatchdog's feed loop and writes the
// magic close. On error the feed loop is resumed: the device is still armed
// and someone must keep petting it.
func (a *lifecycleAdapter) MagicClose() error {
	swd := a.swd
	swd.mutex.Lock()
	wasArmed := swd.status == Armed
	if wasArmed {
		swd.stop()
	}
	swd.mutex.Unlock()

	err := func() error {
		swd.mutex.Lock()
		defer swd.mutex.Unlock()
		return swd.impl.disarm()
	}()
	if err != nil {
		if wasArmed {
			// The close failed: the device is most likely still
			// held and running. Resume feeding so an unplanned
			// reboot cannot fire while the transition is retried.
			swd.mutex.Lock()
			swd.startFeeding()
			swd.status = Armed
			swd.mutex.Unlock()
		}
		return err
	}

	swd.mutex.Lock()
	defer swd.mutex.Unlock()
	swd.status = Disarmed
	return nil
}

// Pet feeds the device (used by the lifecycle's hold/fail-safe pet loops;
// the synchronizedWatchdog's own feed loop is redundant there but harmless -
// any write is a pet).
func (a *lifecycleAdapter) Pet() error {
	swd := a.swd
	swd.mutex.Lock()
	defer swd.mutex.Unlock()
	return swd.impl.feed()
}

// PetInterval returns how often the device must be petted.
func (a *lifecycleAdapter) PetInterval() time.Duration {
	swd := a.swd
	swd.mutex.Lock()
	defer swd.mutex.Unlock()
	if swd.timeout <= 0 {
		return 20 * time.Second
	}
	return swd.timeout / 3
}

// prober returns the prober injected into the watchdog (nil when absent,
// e.g. fakes).
func (a *lifecycleAdapter) prober() *watchdoginfo.Prober {
	swd := a.swd
	swd.mutex.Lock()
	defer swd.mutex.Unlock()
	if swd.prober == nil {
		return nil
	}
	return swd.prober
}

// ArmingRefusedError is returned when a (re-)arm attempt is refused by the
// nowayout policy.
type ArmingRefusedError struct {
	Policy   watchdoginfo.NowayoutPolicy
	Nowayout watchdoginfo.NowayoutValue
}

func (e *ArmingRefusedError) Error() string {
	return "watchdog arming refused by watchdogNowayoutPolicy=" + e.Policy.String() +
		" (nowayout=" + e.Nowayout.String() + "); set the policy to AllowNowayout to arm anyway"
}

// probeNowayout runs the read-only nowayout probe against the resolved
// device path. Called from NewLinux after device resolution and before the
// device is opened; the result is stored for the arming gate and reporting.
func probeNowayout(prober *watchdoginfo.Prober, devicePath string, log logr.Logger) watchdoginfo.Nowayout {
	result := prober.ProbeNowayout(devicePath)
	switch result.Value {
	case watchdoginfo.NowayoutTrue:
		log.Info("nowayout watchdog detected", "device", devicePath, "diagnostics", result.Diagnostics.String())
	case watchdoginfo.NowayoutUnknown:
		log.Info("watchdog nowayout state could not be determined", "device", devicePath,
			"diagnostics", result.Diagnostics.String())
	}
	return result
}

// ensure the context import stays used in future extensions.
var _ = context.Background
