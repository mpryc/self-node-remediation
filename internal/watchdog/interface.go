package watchdog

import (
	"context"
	"time"

	"github.com/medik8s/common/pkg/watchdoginfo"
)

// Watchdog is the public facing interface for the watchdog
type Watchdog interface {
	// Start should be called by the manager and block on the given context
	Start(ctx context.Context) error
	// Returns a channel that is closed when initialization is complete,
	// regardless of outcome. Callers should check `Status()` to determine
	// whether the watchdog armed successfully.
	Started() <-chan struct{}
	// Status shows current watchdog status
	Status() watchdogStatus
	// Stop stops feeding the watchdog, which results in a reboot of the node
	Stop()
	// GetTimeout returns the watchdog timeout when it reboots the node without feeding
	GetTimeout() time.Duration
	// LastFoodTime return the last time the watchdog was fed
	LastFoodTime() time.Time
	// Nowayout returns the probed effective nowayout state of the device
	// (watchdoginfo.NowayoutUnknown when it could not be probed). The
	// probe is read-only and never opened the device.
	Nowayout() watchdoginfo.NowayoutValue
	// DevicePath returns the resolved device node path the watchdog uses
	// ("" for fakes). It is the probe/verification target.
	DevicePath() string
}

// SafetyController is the watchdog-safety surface of a real (Linux)
// watchdog: the arming gate configuration, the probe findings, the fencing
// gate, the startup maintenance modes and the maintenance lifecycle.
// Implemented by the synchronized watchdog; agents type-assert the Watchdog
// interface to it.
type SafetyController interface {
	Watchdog
	// SetNowayoutPolicy sets the arming gate policy (before Start).
	SetNowayoutPolicy(policy watchdoginfo.NowayoutPolicy)
	// NowayoutDiagnostics returns the diagnostics collected alongside the
	// nowayout probe, for events and logs.
	NowayoutDiagnostics() watchdoginfo.Diagnostics
	// FencingAllowed reports whether self-initiated fencing may run
	// (false while the maintenance lifecycle is in maintenance mode).
	FencingAllowed() bool
	// SetStartupDisarmed makes the watchdog skip opening the device at
	// startup (watchdogMode=Disarmed; nothing to adopt).
	SetStartupDisarmed()
	// SetStartupHoldAdoption makes the watchdog open and feed the device
	// at startup without arming the trigger (adopting a running nowayout
	// device left by a previous agent).
	SetStartupHoldAdoption()
	// AttachLifecycle wires the maintenance lifecycle and returns it.
	AttachLifecycle(cfg watchdoginfo.LifecycleConfig) *watchdoginfo.Lifecycle
}

// watchdogImpl is the internal interface providing the implementation specific methods of a watchdog
type watchdogImpl interface {
	start() (*time.Duration, error)
	feed() error
	disarm() error
}
