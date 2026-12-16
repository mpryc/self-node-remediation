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

package watchdog_test

import (
	"context"
	"os"
	"time"

	"github.com/go-logr/logr"
	"github.com/medik8s/common/pkg/watchdoginfo"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/medik8s/self-node-remediation/v5/internal/watchdog"
)

func setSoftwareRebootEnv(value string) {
	Expect(os.Setenv(watchdog.IsSoftwareRebootEnabledEnvVar, value)).To(Succeed())
	DeferCleanup(os.Unsetenv, watchdog.IsSoftwareRebootEnabledEnvVar)
}

// fakeSafety builds a fixture-backed fake watchdog carrying watchdog-safety
// findings. The fixture simulates the kernel: the fake's disarm stops a
// normal device and leaves a nowayout device running.
func fakeSafety(isStartSuccessful bool, nowayout watchdoginfo.NowayoutValue) (watchdog.FakeSafetyWatchdog, *watchdoginfo.Fixture) {
	f, err := watchdoginfo.NewFixture()
	Expect(err).NotTo(HaveOccurred())
	DeferCleanup(f.Cleanup)
	nowayoutValue := "0"
	if nowayout == watchdoginfo.NowayoutTrue {
		nowayoutValue = "1"
	}
	Expect(f.AddDevice(watchdoginfo.DeviceSpec{
		Name:     "watchdog0",
		Nowayout: nowayoutValue,
		State:    "inactive",
		Identity: "softdog",
		Dev:      "10:130",
		DevNode:  "watchdog0",
	})).To(Succeed())

	devicePath := f.DevDir + "/watchdog0"
	wd := watchdog.NewFakeWithSafety(isStartSuccessful, &watchdog.SafetyInfo{
		DevicePath: devicePath,
		NowayoutProbe: watchdoginfo.Nowayout{
			Value:  nowayout,
			Device: devicePath,
		},
	}, f.Prober())
	wd.SetSysfsFixture(f, "watchdog0")
	return wd, f
}

var _ = Describe("Watchdog arming gate", func() {

	policyMatrix := []struct {
		policy   watchdoginfo.NowayoutPolicy
		nowayout watchdoginfo.NowayoutValue
		armed    bool
	}{
		// WarnAndArm (default): zero-regression, arms everything.
		{watchdoginfo.PolicyWarnAndArm, watchdoginfo.NowayoutTrue, true},
		{watchdoginfo.PolicyWarnAndArm, watchdoginfo.NowayoutFalse, true},
		{watchdoginfo.PolicyWarnAndArm, watchdoginfo.NowayoutUnknown, true},
		{watchdoginfo.PolicyAllowNowayout, watchdoginfo.NowayoutTrue, true},
		{watchdoginfo.PolicyAllowNowayout, watchdoginfo.NowayoutUnknown, true},
		// Refuse: only definitively-clean devices arm.
		{watchdoginfo.PolicyRefuse, watchdoginfo.NowayoutFalse, true},
		{watchdoginfo.PolicyRefuse, watchdoginfo.NowayoutTrue, false},
		// Unknown is treated conservatively as nowayout under Refuse.
		{watchdoginfo.PolicyRefuse, watchdoginfo.NowayoutUnknown, false},
	}

	for _, tc := range policyMatrix {
		tc := tc
		name := string(tc.policy) + "-nowayout-" + string(tc.nowayout)
		status := "refuses-to-arm"
		if tc.armed {
			status = "arms"
		}
		Context(name+" "+status, func() {
			It("should apply the policy before opening the device", func(ctx SpecContext) {
				setSoftwareRebootEnv("true")

				wd, _ := fakeSafety(true, tc.nowayout)
				wd.SetNowayoutPolicy(tc.policy)

				go func() {
					defer GinkgoRecover()
					Expect(wd.Start(ctx)).To(Succeed())
				}()

				Eventually(wd.Started(), 1*time.Second).Should(BeClosed())
				expected := watchdog.Armed
				if !tc.armed {
					expected = watchdog.UnarmedBlocked
				}
				Expect(wd.Status()).To(Equal(expected))
			})
		})
	}

	Context("Refuse with software reboot disabled", func() {
		It("should fail the start: the node would have no reboot capability", func(ctx SpecContext) {
			setSoftwareRebootEnv("false")

			wd, _ := fakeSafety(true, watchdoginfo.NowayoutTrue)
			wd.SetNowayoutPolicy(watchdoginfo.PolicyRefuse)

			err := wd.Start(ctx)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("no reboot capability"))
			Eventually(wd.Started(), 1*time.Second).Should(BeClosed())
			Expect(wd.Status()).To(Equal(watchdog.Disarmed))
		})
	})

	Context("Refuse with an unparseable software-reboot env", func() {
		It("should fail the start with a parse error", func(ctx SpecContext) {
			setSoftwareRebootEnv("not-a-bool")

			wd, _ := fakeSafety(true, watchdoginfo.NowayoutTrue)
			wd.SetNowayoutPolicy(watchdoginfo.PolicyRefuse)

			err := wd.Start(ctx)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("software reboot check failed"))
			Eventually(wd.Started(), 1*time.Second).Should(BeClosed())
		})
	})
})

var _ = Describe("Watchdog startup maintenance modes", func() {
	Context("startupDisarmed never opens the device", func() {
		It("should stay disarmed", func(ctx SpecContext) {
			setSoftwareRebootEnv("true")

			wd, f := fakeSafety(true, watchdoginfo.NowayoutFalse)
			wd.SetStartupDisarmed()

			go func() {
				defer GinkgoRecover()
				Expect(wd.Start(ctx)).To(Succeed())
			}()
			Eventually(wd.Started(), 1*time.Second).Should(BeClosed())
			Expect(wd.Status()).To(Equal(watchdog.Disarmed))
			// The device state must be untouched (never opened).
			Expect(f.Prober().VerifyDisarmed(f.DevDir + "/watchdog0")).To(Equal(watchdoginfo.DisarmVerified))
			Consistently(func() watchdog.WatchdogStatus {
				return wd.Status()
			}, 200*time.Millisecond, 50*time.Millisecond).Should(Equal(watchdog.Disarmed))
		})
	})

	Context("startupHoldAdoption opens and feeds without the trigger", func() {
		It("should be armed (petting) with the device running", func(ctx SpecContext) {
			setSoftwareRebootEnv("true")

			wd, f := fakeSafety(true, watchdoginfo.NowayoutTrue)
			// Simulate a device left running by a previous agent.
			Expect(f.SetSysfsAttribute("watchdog0", "state", "active")).To(Succeed())
			wd.SetStartupHoldAdoption()

			go func() {
				defer GinkgoRecover()
				Expect(wd.Start(ctx)).To(Succeed())
			}()
			Eventually(wd.Started(), 1*time.Second).Should(BeClosed())
			Expect(wd.Status()).To(Equal(watchdog.Armed))
			Expect(wd.GetTimeout()).To(Equal(1 * time.Second))
		})
	})

	Context("startupHoldAdoption when the device cannot be opened", func() {
		It("should report malfunction without failing the agent", func(ctx SpecContext) {
			setSoftwareRebootEnv("true")

			wd, _ := fakeSafety(false, watchdoginfo.NowayoutTrue)
			wd.SetStartupHoldAdoption()

			go func() {
				defer GinkgoRecover()
				Expect(wd.Start(ctx)).To(Succeed())
			}()
			Eventually(wd.Started(), 1*time.Second).Should(BeClosed())
			Expect(wd.Status()).To(Equal(watchdog.Malfunction))
		})
	})
})

var _ = Describe("Watchdog maintenance lifecycle", func() {
	It("disarms via the lifecycle, suppresses fencing, and re-arms", func(ctx SpecContext) {
		setSoftwareRebootEnv("true")

		wd, f := fakeSafety(true, watchdoginfo.NowayoutFalse)
		lifecycle := wd.AttachLifecycle(watchdoginfo.LifecycleConfig{
			DevicePath:   f.DevDir + "/watchdog0",
			Prober:       f.Prober(),
			InitialState: watchdoginfo.NodeStateArmed,
			Logger:       logr.Discard(),
		})

		lifecycleCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		go func() {
			_ = lifecycle.Run(lifecycleCtx)
		}()

		go func() {
			defer GinkgoRecover()
			Expect(wd.Start(ctx)).To(Succeed())
		}()
		Eventually(wd.Started(), 1*time.Second).Should(BeClosed())
		Eventually(func() watchdog.WatchdogStatus {
			return wd.Status()
		}, 1*time.Second, 50*time.Millisecond).Should(Equal(watchdog.Armed))

		// Fencing allowed while armed.
		Expect(wd.FencingAllowed()).To(BeTrue())

		// Disarm through the lifecycle: maintenance flag set before the
		// magic close; the fixture device actually stops.
		lifecycle.SetDesired(watchdoginfo.ModeDisarmed)
		Eventually(func() watchdoginfo.NodeState {
			return lifecycle.State()
		}, 2*time.Second, 50*time.Millisecond).Should(Equal(watchdoginfo.NodeStateDisarmed))
		Expect(wd.FencingAllowed()).To(BeFalse())
		Expect(f.Prober().VerifyDisarmed(f.DevDir + "/watchdog0")).To(Equal(watchdoginfo.DisarmVerified))

		// Stop is the fencing action: a no-op in maintenance mode.
		wd.Stop()
		Expect(wd.Status()).To(Equal(watchdog.Disarmed))

		// Re-arm restores the trigger.
		lifecycle.SetDesired(watchdoginfo.ModeArmed)
		Eventually(func() watchdoginfo.NodeState {
			return lifecycle.State()
		}, 2*time.Second, 50*time.Millisecond).Should(Equal(watchdoginfo.NodeStateArmed))
		Expect(wd.FencingAllowed()).To(BeTrue())
		Expect(wd.Status()).To(Equal(watchdog.Armed))
	})

	It("a nowayout device enters hold: petting continues, fencing suppressed", func(ctx SpecContext) {
		setSoftwareRebootEnv("true")

		wd, f := fakeSafety(true, watchdoginfo.NowayoutTrue)
		lifecycle := wd.AttachLifecycle(watchdoginfo.LifecycleConfig{
			DevicePath:   f.DevDir + "/watchdog0",
			Prober:       f.Prober(),
			InitialState: watchdoginfo.NodeStateArmed,
			Logger:       logr.Discard(),
		})

		lifecycleCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		go func() {
			_ = lifecycle.Run(lifecycleCtx)
		}()

		go func() {
			defer GinkgoRecover()
			Expect(wd.Start(ctx)).To(Succeed())
		}()
		Eventually(func() watchdog.WatchdogStatus {
			return wd.Status()
		}, 1*time.Second, 50*time.Millisecond).Should(Equal(watchdog.Armed))

		lifecycle.SetDesired(watchdoginfo.ModeDisarmed)
		Eventually(func() watchdoginfo.NodeState {
			return lifecycle.State()
		}, 2*time.Second, 50*time.Millisecond).Should(Equal(watchdoginfo.NodeStateNowayoutHold))

		// The device could not be stopped (still active) and the agent
		// holds it, petting forever.
		Expect(f.Prober().VerifyDisarmed(f.DevDir + "/watchdog0")).To(Equal(watchdoginfo.DisarmStillActive))
		Expect(wd.Status()).To(Equal(watchdog.Armed))
		Expect(wd.FencingAllowed()).To(BeFalse())

		// Re-arm from hold restores the trigger.
		lifecycle.SetDesired(watchdoginfo.ModeArmed)
		Eventually(func() watchdoginfo.NodeState {
			return lifecycle.State()
		}, 2*time.Second, 50*time.Millisecond).Should(Equal(watchdoginfo.NodeStateArmed))
		Expect(wd.FencingAllowed()).To(BeTrue())
	})
})
