package reboot

import (
	"context"
	"os"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	ctrl "sigs.k8s.io/controller-runtime"

	"github.com/medik8s/self-node-remediation/v5/internal/watchdog"
)

var isSoftwareRebootCalled bool

var _ = Describe("Rebooter tests", func() {
	var rebooter *watchdogRebooter

	Describe("Crash on start", func() {
		BeforeEach(func() {
			wd := watchdog.NewFake(false)
			rebooter = &watchdogRebooter{wd: wd, log: ctrl.Log.WithName("fake rebooter"), softwareRebootHook: fakeSoftwareReboot}

		})

		AfterEach(func() {
			isSoftwareRebootCalled = false
		})

		Context("Software reboot is not configured", func() {
			It("watchdog should not start", func() {
				wd := rebooter.wd
				err := wd.Start(context.TODO())
				Expect(err).To(HaveOccurred())
				Expect(err.Error()).To(ContainSubstring("software reboot check failed"))
				Expect(wd.Status()).To(Equal(watchdog.Disarmed))
			})
		})

		Context("Software reboot is disabled", func() {
			BeforeEach(func() {
				_ = os.Setenv(watchdog.IsSoftwareRebootEnabledEnvVar, "false")
			})
			AfterEach(func() {
				_ = os.Unsetenv(watchdog.IsSoftwareRebootEnabledEnvVar)
			})
			It("watchdog should not start", func() {
				wd := rebooter.wd
				err := wd.Start(context.TODO())
				Expect(err).To(HaveOccurred())
				Expect(err.Error()).To(ContainSubstring("software reboot is disabled"))
				Expect(wd.Status()).To(Equal(watchdog.Disarmed))
			})
		})

		Context("Software reboot is enabled", func() {
			BeforeEach(func() {
				_ = os.Setenv(watchdog.IsSoftwareRebootEnabledEnvVar, "true")
			})
			AfterEach(func() {
				_ = os.Unsetenv(watchdog.IsSoftwareRebootEnabledEnvVar)
			})
			It("should return healthy", func() {
				wd := rebooter.wd
				err := wd.Start(context.TODO())
				Expect(err).ToNot(HaveOccurred())
				Expect(wd.Status()).To(Equal(watchdog.Malfunction))
				//Verify reboot goes as expected
				Expect(rebooter.Reboot()).ToNot(HaveOccurred())
				Expect(isSoftwareRebootCalled).To(BeTrue())
			})
		})
	})

	Describe("Software reboot commands", func() {
		BeforeEach(func() {
			rebooter = &watchdogRebooter{log: ctrl.Log.WithName("fake rebooter")}
		})

		It("should succeed when a later command succeeds", func() {
			Expect(rebooter.runRebootCommands([][]string{{"false"}, {"true"}})).To(Succeed())
		})

		It("should return an error when all commands fail", func() {
			err := rebooter.runRebootCommands([][]string{{"false"}, {"/nonexistent/reboot", "-f"}})
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("all software reboot methods failed"))
			Expect(err.Error()).To(ContainSubstring("/nonexistent/reboot -f"))
		})
	})

	Describe("Fencing gate (watchdog maintenance mode)", func() {
		var gate *fakeGate

		BeforeEach(func() {
			_ = os.Setenv(watchdog.IsSoftwareRebootEnabledEnvVar, "true")
			DeferCleanup(func() { _ = os.Unsetenv(watchdog.IsSoftwareRebootEnabledEnvVar) })

			gate = &fakeGate{}
			wd := watchdog.NewFake(true)
			rebooter = &watchdogRebooter{
				wd:                 wd,
				log:                ctrl.Log.WithName("fake rebooter"),
				softwareRebootHook: fakeSoftwareReboot,
				fencingGate:        gate,
			}
			go func() {
				defer GinkgoRecover()
				_ = wd.Start(context.Background())
			}()
			Eventually(wd.Started(), time.Second).Should(BeClosed())
			Eventually(func() watchdog.WatchdogStatus {
				return wd.Status()
			}, time.Second, 50*time.Millisecond).Should(Equal(watchdog.Armed))
		})

		AfterEach(func() {
			isSoftwareRebootCalled = false
		})

		It("should suppress the watchdog fencing while maintenance mode is active", func() {
			gate.allowed = false
			Expect(rebooter.Reboot()).To(Succeed())
			// No software reboot either: no self-initiated reboot of
			// any kind.
			Expect(isSoftwareRebootCalled).To(BeFalse())
			// The watchdog was NOT triggered (no fencing).
			Expect(rebooter.wd.Status()).To(Equal(watchdog.Armed))
		})

		It("should re-enable fencing when the gate opens", func() {
			gate.allowed = false
			Expect(rebooter.Reboot()).To(Succeed())
			Expect(rebooter.wd.Status()).To(Equal(watchdog.Armed))

			gate.allowed = true
			Expect(rebooter.Reboot()).To(Succeed())
			Expect(rebooter.wd.Status()).To(Equal(watchdog.Triggered))
			Expect(isSoftwareRebootCalled).To(BeFalse())
		})
	})
})

// fakeGate is a controllable FencingGate for tests.
type fakeGate struct {
	allowed bool
}

func (g *fakeGate) FencingAllowed() bool { return g.allowed }

func fakeSoftwareReboot() error {
	isSoftwareRebootCalled = true
	return nil
}
