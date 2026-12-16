package watchdog

import (
	"context"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/go-logr/logr"
	"github.com/medik8s/common/pkg/watchdoginfo"
	"github.com/pkg/errors"

	"k8s.io/apimachinery/pkg/util/wait"
)

var _ Watchdog = &synchronizedWatchdog{}

const (
	Disarmed watchdogStatus = iota
	Armed
	Triggered
	Malfunction
)

const (
	IsSoftwareRebootEnabledEnvVar = "IS_SOFTWARE_REBOOT_ENABLED"
)

type watchdogStatus uint8

// WatchdogStatus is the exported name of the watchdog status type (the
// values are the Disarmed/Armed/Triggered/Malfunction/UnarmedBlocked
// constants); exported for tests and agent-side wiring.
type WatchdogStatus = watchdogStatus

// synchronizedWatchdog implements the Watchdog interface with synchronized calls of the implementation specific methods
type synchronizedWatchdog struct {
	impl         watchdogImpl
	timeout      time.Duration
	status       watchdogStatus
	stop         context.CancelFunc
	mutex        sync.Mutex
	lastFoodTime time.Time
	log          logr.Logger
	started      chan struct{}

	// safety holds the read-only nowayout findings collected while
	// resolving the device (nil for fakes).
	safety *SafetyInfo
	// nowayoutPolicy is the arming gate policy (spec.watchdogNowayoutPolicy,
	// normalized); zero value WarnAndArm = arm regardless, today's
	// behavior.
	nowayoutPolicy watchdoginfo.NowayoutPolicy
	// startup controls what Start does with the device (see startupMode).
	startup startupMode
	// prober verifies disarms and re-probes nowayout on re-arm (nil for
	// fakes).
	prober *watchdoginfo.Prober
	// lifecycle, once attached, owns all runtime disarm/re-arm
	// transitions; fencing (Stop) is suppressed while it reports
	// maintenance mode.
	lifecycle *watchdoginfo.Lifecycle
}

func newSynced(log logr.Logger, impl watchdogImpl) *synchronizedWatchdog {
	return newSyncedWithSafety(log, impl, nil)
}

// newSyncedWithSafety builds a synchronizedWatchdog carrying the safety
// findings (resolved device path + nowayout probe result).
func newSyncedWithSafety(log logr.Logger, impl watchdogImpl, safety *SafetyInfo) *synchronizedWatchdog {
	return &synchronizedWatchdog{
		impl:    impl,
		log:     log,
		status:  Disarmed,
		started: make(chan struct{}),
		safety:  safety,
	}
}

func (swd *synchronizedWatchdog) Start(ctx context.Context) error {
	if err := swd.init(); err != nil {
		return err
	}
	if swd.Status() != Armed {
		return nil
	}

	swd.startFeeding()

	<-ctx.Done()

	// pod is being stopped, disarm!
	swd.mutex.Lock()
	defer swd.mutex.Unlock()

	if swd.status == Armed {
		if swd.lifecycle != nil && swd.lifecycle.MaintenanceMode() {
			// Maintenance mode (or nowayout-hold): keep petting until
			// the process exits. Disarming at shutdown is either
			// already done (disarmed) or impossible (a nowayout device
			// cannot be stopped; stopping the petting would reboot the
			// node while a replacement agent may not be up yet).
			swd.log.Info("shutting down in watchdog maintenance mode; continuing to pet until process exit")
			return nil
		}
		if err := swd.impl.disarm(); err != nil {
			swd.log.Error(err, "failed to disarm watchdog!")
		} else {
			swd.log.Info("disarmed watchdog")
			// we can stop feeding after disarm
			swd.stop()
			swd.status = Disarmed
		}
	}

	return nil
}

func (swd *synchronizedWatchdog) init() error {
	swd.mutex.Lock()
	defer swd.mutex.Unlock()

	select {
	case <-swd.started:
		return errors.New("watchdog was started more than once. This is likely to be caused by being added to a manager multiple times")
	default:
	}

	defer close(swd.started)

	// Startup maintenance modes (watchdogMode=Disarmed on agent start):
	// the agent read the config CR before opening any device.
	switch swd.startup {
	case startupDisarmed:
		// Disarm must never self-heal into re-arm: an agent restarting
		// while the config says Disarmed stays disarmed - the device is
		// never opened.
		swd.status = Disarmed
		swd.log.Info("watchdog not started: watchdogMode=Disarmed (maintenance mode at startup)")
		return nil
	case startupHoldAdoption:
		// A nowayout device left running by a previous agent (nowayout-
		// hold) must be petted forever or the node reboots. Open and
		// feed it; the maintenance flag keeps the trigger suppressed.
		// The arming policy is deliberately skipped: this is not arming
		// for fencing, it is keeping the node alive.
		timeout, err := swd.impl.start()
		if err != nil {
			// Someone else may hold the device (EBUSY) or it vanished.
			// The agent keeps running: detection and reporting stay on,
			// the state reports as unknown (device held / unavailable).
			swd.status = Malfunction
			swd.log.Error(err, "failed to adopt a running watchdog for hold petting at startup")
			return nil
		}
		swd.timeout = *timeout
		swd.status = Armed
		if swd.safety != nil {
			swd.log.Info("adopted a running watchdog for hold petting at startup (maintenance mode)", "device", swd.safety.DevicePath)
		}
		return nil
	}

	// Arming gate (spec.watchdogNowayoutPolicy): decide BEFORE the device
	// is opened. Refuse means the agent deliberately runs without watchdog
	// fencing on nowayout (or unknown-state) devices; the existing
	// software-reboot fallback preserves reboot capability. Detection and
	// reporting stay on.
	if swd.safety != nil && !swd.nowayoutPolicy.AllowsArming(swd.safety.NowayoutProbe.Value) {
		isSoftwareRebootEnabled, err := IsSoftwareRebootEnabled()
		if err != nil {
			return errors.Wrapf(err, "software reboot check failed while refusing to arm nowayout watchdog: %v", err)
		}
		if !isSoftwareRebootEnabled {
			return errors.New("refusing to arm nowayout watchdog and software reboot is disabled - " +
				"the node would have no reboot capability; set watchdogNowayoutPolicy to AllowNowayout or enable software reboot")
		}
		swd.status = UnarmedBlocked
		swd.log.Info("refusing to arm nowayout watchdog per watchdogNowayoutPolicy",
			"policy", swd.nowayoutPolicy, "nowayout", swd.safety.NowayoutProbe.Value,
			"device", swd.safety.DevicePath,
			"diagnostics", swd.safety.NowayoutProbe.Diagnostics.String())
		return nil
	}

	timeout, startErr := swd.impl.start()
	if startErr != nil {
		//In case can't use software reboot return an error
		isSoftwareRebootEnabled, err := IsSoftwareRebootEnabled()
		if err != nil {
			return errors.Wrapf(err, "software reboot check failed while handling watchdog start failure: %v", startErr)
		}

		if !isSoftwareRebootEnabled {
			return errors.Wrapf(startErr, "failed to start watchdog, software reboot is disabled")
		} else {
			swd.status = Malfunction
			swd.log.Error(startErr, "error while starting watchdog, reverting to software reboot")
			return nil
		}
	}
	swd.timeout = *timeout
	swd.status = Armed
	swd.log.Info("watchdog started")
	return nil
}

func (swd *synchronizedWatchdog) startFeeding() {
	feedCtx, cancel := context.WithCancel(context.Background())
	swd.stop = cancel
	// feed until stopped
	go wait.NonSlidingUntilWithContext(feedCtx, func(feedCtx context.Context) {
		swd.mutex.Lock()
		defer swd.mutex.Unlock()
		// prevent feeding of a disarmed watchdog in case the context isn't cancelled yet
		if swd.status != Armed {
			return
		}
		if err := swd.impl.feed(); err != nil {
			swd.log.Error(err, "failed to feed watchdog!")
		} else {
			swd.lastFoodTime = time.Now()
		}
	}, swd.timeout/3)
}

func (swd *synchronizedWatchdog) Started() <-chan struct{} {
	return swd.started
}

func (swd *synchronizedWatchdog) Stop() {
	swd.mutex.Lock()
	defer swd.mutex.Unlock()
	// Fencing gate: while the maintenance lifecycle reports maintenance
	// mode (watchdogMode=Disarmed) no self-initiated fencing happens -
	// the agent keeps petting and the node stays up. The flag is read
	// atomically with the petting decision (same mutex), so there is no
	// window where a disarm-in-progress can be overtaken by a fencing
	// decision.
	if swd.lifecycle != nil && swd.lifecycle.MaintenanceMode() {
		swd.log.Info("fencing suppressed: watchdog maintenance mode is active, keeping the node alive")
		return
	}
	if swd.status == Armed {
		swd.stop()
		swd.status = Triggered
	}
}

func (swd *synchronizedWatchdog) GetTimeout() time.Duration {
	swd.mutex.Lock()
	defer swd.mutex.Unlock()
	return swd.timeout
}

func (swd *synchronizedWatchdog) LastFoodTime() time.Time {
	swd.mutex.Lock()
	defer swd.mutex.Unlock()
	return swd.lastFoodTime
}

func (swd *synchronizedWatchdog) Status() watchdogStatus {
	swd.mutex.Lock()
	defer swd.mutex.Unlock()
	return swd.status
}

func IsSoftwareRebootEnabled() (bool, error) {
	softwareRebootEnabledEnv := os.Getenv(IsSoftwareRebootEnabledEnvVar)
	softwareRebootEnabled, err := strconv.ParseBool(softwareRebootEnabledEnv)
	if err != nil {
		return false, errors.Wrapf(err, "failed to convert IS_SOFTWARE_REBOOT_ENABLED env value to boolean. value is: %s", softwareRebootEnabledEnv)
	}
	return softwareRebootEnabled, nil
}
