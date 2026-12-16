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
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/medik8s/common/pkg/watchdoginfo"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	v1alpha1 "github.com/medik8s/self-node-remediation/v5/api/v1alpha1"
	"github.com/medik8s/self-node-remediation/v5/internal/watchdog"
)

const testNamespace = "test-namespace"

func testScheme(t *testing.T) *runtime.Scheme {
	sch := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(sch); err != nil {
		t.Fatalf("failed to build the scheme: %v", err)
	}
	if err := v1alpha1.AddToScheme(sch); err != nil {
		t.Fatalf("failed to add v1alpha1: %v", err)
	}
	return sch
}

func fakeClient(t *testing.T, objs ...client.Object) client.WithWatch {
	sch := testScheme(t)
	return fake.NewClientBuilder().
		WithScheme(sch).
		WithObjects(objs...).
		WithStatusSubresource(&v1alpha1.SelfNodeRemediation{}, &corev1.Node{}).
		Build()
}

func newNode(name string) *corev1.Node {
	return &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: name}}
}

func newConfig(mode v1alpha1.WatchdogModeType, policy v1alpha1.WatchdogNowayoutPolicyType) *v1alpha1.SelfNodeRemediationConfig {
	config := v1alpha1.NewDefaultSelfNodeRemediationConfig()
	config.Namespace = testNamespace
	config.Generation = 7
	if mode != "" {
		config.Spec.WatchdogMode = &mode
	}
	if policy != "" {
		config.Spec.WatchdogNowayoutPolicy = &policy
	}
	return &config
}

func TestParseNodeReport(t *testing.T) {
	reportTime := time.Now().UTC().Truncate(time.Second)

	t.Run("full report", func(t *testing.T) {
		node := newNode("node-a")
		node.Annotations = map[string]string{
			WatchdogStateAnnotation:              "disarmed",
			WatchdogNowayoutAnnotation:           "true",
			WatchdogObservedGenerationAnnotation: "42",
			WatchdogReportTimeAnnotation:         reportTime.Format(time.RFC3339),
			WatchdogDisarmBlockedByAnnotation:    "SelfNodeRemediation/a,SelfNodeRemediation/b",
			WatchdogDeviceAnnotation:             "/dev/watchdog0",
		}
		report, ok := ParseNodeReport(node)
		if !ok {
			t.Fatal("expected a report")
		}
		if report.NodeName != "node-a" ||
			report.State != watchdoginfo.NodeStateDisarmed ||
			report.Nowayout != watchdoginfo.NowayoutTrue ||
			report.ObservedGeneration != 42 ||
			!report.LastReportTime.Equal(reportTime) ||
			len(report.DisarmBlockedBy) != 2 ||
			report.DisarmBlockedBy[0] != "SelfNodeRemediation/a" {
			t.Errorf("unexpected report: %+v", report)
		}
	})

	t.Run("missing state annotation carries no report", func(t *testing.T) {
		node := newNode("node-a")
		if _, ok := ParseNodeReport(node); ok {
			t.Error("nodes without the state annotation carry no report")
		}
	})

	t.Run("missing optional fields default safely", func(t *testing.T) {
		node := newNode("node-a")
		node.Annotations = map[string]string{WatchdogStateAnnotation: "armed"}
		report, ok := ParseNodeReport(node)
		if !ok {
			t.Fatal("expected a report")
		}
		if report.Nowayout != watchdoginfo.NowayoutUnknown {
			t.Errorf("expected unknown nowayout, got %q", report.Nowayout)
		}
		if report.ObservedGeneration != 0 {
			t.Errorf("expected generation 0, got %d", report.ObservedGeneration)
		}
		if !report.LastReportTime.IsZero() {
			t.Error("expected zero report time")
		}
		if report.DisarmBlockedBy != nil {
			t.Errorf("expected no blockers, got %v", report.DisarmBlockedBy)
		}
	})

	t.Run("garbage timestamps and generations are tolerated", func(t *testing.T) {
		node := newNode("node-a")
		node.Annotations = map[string]string{
			WatchdogStateAnnotation:              "unknown",
			WatchdogNowayoutAnnotation:           "banana",
			WatchdogObservedGenerationAnnotation: "not-a-number",
			WatchdogReportTimeAnnotation:         "not-a-time",
		}
		report, ok := ParseNodeReport(node)
		if !ok {
			t.Fatal("expected a report")
		}
		if report.Nowayout != watchdoginfo.NowayoutUnknown {
			t.Errorf("garbage nowayout should normalize to unknown, got %q", report.Nowayout)
		}
		if !report.LastReportTime.IsZero() {
			t.Error("garbage time should stay zero (stale)")
		}
	})
}

// ctrlRequest builds a reconcile request.
func ctrlRequest(namespace, name string) ctrl.Request {
	return ctrl.Request{NamespacedName: types.NamespacedName{Namespace: namespace, Name: name}}
}

func TestReadConfig(t *testing.T) {
	t.Run("missing CR yields the defaults (absent = today)", func(t *testing.T) {
		c := fakeClient(t)
		config := ReadConfig(c, testNamespace)
		if config.Mode != watchdoginfo.ModeArmed ||
			config.NowayoutPolicy != watchdoginfo.PolicyWarnAndArm ||
			config.DisarmPolicy != watchdoginfo.DisarmPolicyBlock ||
			config.Generation != 0 {
			t.Errorf("unexpected defaults: %+v", config)
		}
	})

	t.Run("values are read from the CR", func(t *testing.T) {
		c := fakeClient(t, newConfig(v1alpha1.WatchdogModeDisarmed, v1alpha1.WatchdogNowayoutPolicyRefuse))
		config := ReadConfig(c, testNamespace)
		if config.Mode != watchdoginfo.ModeDisarmed ||
			config.NowayoutPolicy != watchdoginfo.PolicyRefuse ||
			config.Generation != 7 {
			t.Errorf("unexpected config: %+v", config)
		}
	})

	t.Run("garbage values normalize to today's behavior", func(t *testing.T) {
		config := newConfig("banana", "banana")
		config.Spec.WatchdogDisarmPolicy = ptrDisarm("banana")
		c := fakeClient(t, config)
		got := ReadConfig(c, testNamespace)
		if got.Mode != watchdoginfo.ModeArmed ||
			got.NowayoutPolicy != watchdoginfo.PolicyWarnAndArm ||
			got.DisarmPolicy != watchdoginfo.DisarmPolicyBlock {
			t.Errorf("garbage should normalize to defaults, got %+v", got)
		}
	})
}

func ptrDisarm(v v1alpha1.WatchdogDisarmPolicyType) *v1alpha1.WatchdogDisarmPolicyType { return &v }

func TestInFlightRemediationGate(t *testing.T) {
	ctx := context.Background()

	inFlight := func(name, nodeName string) *v1alpha1.SelfNodeRemediation {
		snr := &v1alpha1.SelfNodeRemediation{ObjectMeta: metav1.ObjectMeta{
			Name: name, Namespace: testNamespace,
		}}
		if nodeName != "" {
			snr.Annotations = map[string]string{"remediation.medik8s.io/node-name": nodeName}
		}
		snr.Status.Phase = v1alpha1Phase("Pre-Reboot-Completed")
		return snr
	}

	t.Run("no CRs means not blocked", func(t *testing.T) {
		c := fakeClient(t)
		m := New(Config{NodeName: "node-a", Namespace: testNamespace, Client: c, Reader: c, Logger: logr.Discard()},
			AgentConfig{})
		blocked, blockers, err := m.inFlightRemediationGate(ctx)
		if err != nil || blocked || blockers != nil {
			t.Errorf("expected unblocked, got %v %v %v", blocked, blockers, err)
		}
	})

	t.Run("a CR targeting my node blocks", func(t *testing.T) {
		c := fakeClient(t, inFlight("snr-a", "node-a"))
		m := New(Config{NodeName: "node-a", Namespace: testNamespace, Client: c, Reader: c, Logger: logr.Discard()},
			AgentConfig{})
		blocked, blockers, err := m.inFlightRemediationGate(ctx)
		if err != nil || !blocked {
			t.Fatalf("expected blocked, got %v %v", blocked, err)
		}
		if len(blockers) != 1 || blockers[0] != testNamespace+"/snr-a" {
			t.Errorf("unexpected blockers %v", blockers)
		}
	})

	t.Run("a CR targeting another node does not block", func(t *testing.T) {
		c := fakeClient(t, inFlight("snr-b", "node-b"))
		m := New(Config{NodeName: "node-a", Namespace: testNamespace, Client: c, Reader: c, Logger: logr.Discard()},
			AgentConfig{})
		blocked, _, err := m.inFlightRemediationGate(ctx)
		if err != nil || blocked {
			t.Errorf("expected unblocked, got %v %v", blocked, err)
		}
	})

	t.Run("a completed remediation does not block", func(t *testing.T) {
		snr := inFlight("snr-a", "node-a")
		snr.Status.Phase = v1alpha1Phase("Fencing-Completed")
		c := fakeClient(t, snr)
		m := New(Config{NodeName: "node-a", Namespace: testNamespace, Client: c, Reader: c, Logger: logr.Discard()},
			AgentConfig{})
		blocked, _, err := m.inFlightRemediationGate(ctx)
		if err != nil || blocked {
			t.Errorf("expected unblocked, got %v %v", blocked, err)
		}
	})

	t.Run("an NHC-timed-out remediation does not block", func(t *testing.T) {
		snr := inFlight("snr-a", "node-a")
		snr.Annotations["remediation.medik8s.io/nhc-timed-out"] = ""
		c := fakeClient(t, snr)
		m := New(Config{NodeName: "node-a", Namespace: testNamespace, Client: c, Reader: c, Logger: logr.Discard()},
			AgentConfig{})
		blocked, _, err := m.inFlightRemediationGate(ctx)
		if err != nil || blocked {
			t.Errorf("expected unblocked, got %v %v", blocked, err)
		}
	})

	t.Run("a deleted remediation does not block", func(t *testing.T) {
		snr := inFlight("snr-a", "node-a")
		now := metav1.Now()
		snr.DeletionTimestamp = &now
		snr.Finalizers = []string{"keep"}
		c := fakeClient(t, snr)
		m := New(Config{NodeName: "node-a", Namespace: testNamespace, Client: c, Reader: c, Logger: logr.Discard()},
			AgentConfig{})
		blocked, _, err := m.inFlightRemediationGate(ctx)
		if err != nil || blocked {
			t.Errorf("expected unblocked, got %v %v", blocked, err)
		}
	})

	t.Run("a CR named after my node (no annotation) blocks", func(t *testing.T) {
		c := fakeClient(t, inFlight("node-a", ""))
		m := New(Config{NodeName: "node-a", Namespace: testNamespace, Client: c, Reader: c, Logger: logr.Discard()},
			AgentConfig{})
		blocked, _, err := m.inFlightRemediationGate(ctx)
		if err != nil || !blocked {
			t.Errorf("expected blocked, got %v %v", blocked, err)
		}
	})
}

// fakeSafetyWatchdog builds a fixture-backed fake SafetyController.
func fakeSafetyWatchdog(t *testing.T, nowayout watchdoginfo.NowayoutValue, state string) (watchdog.FakeSafetyWatchdog, *watchdoginfo.Fixture) {
	t.Helper()
	f, err := watchdoginfo.NewFixture()
	if err != nil {
		t.Fatalf("failed to create fixture: %v", err)
	}
	t.Cleanup(f.Cleanup)
	nowayoutValue := "0"
	if nowayout == watchdoginfo.NowayoutTrue {
		nowayoutValue = "1"
	}
	if err := f.AddDevice(watchdoginfo.DeviceSpec{
		Name:     "watchdog0",
		Nowayout: nowayoutValue,
		State:    state,
		Identity: "softdog",
		Dev:      "10:130",
		DevNode:  "watchdog0",
	}); err != nil {
		t.Fatalf("failed to add device: %v", err)
	}

	devicePath := f.DevDir + "/watchdog0"
	wd := watchdog.NewFakeWithSafety(true, &watchdog.SafetyInfo{
		DevicePath: devicePath,
		NowayoutProbe: watchdoginfo.Nowayout{
			Value:  nowayout,
			Device: devicePath,
		},
	}, f.Prober())
	wd.SetSysfsFixture(f, "watchdog0")
	return wd, f
}

func TestStartupLifecycleState(t *testing.T) {
	t.Run("mode Disarmed with a stopped device never opens it", func(t *testing.T) {
		wd, f := fakeSafetyWatchdog(t, watchdoginfo.NowayoutFalse, "inactive")
		c := fakeClient(t, newNode("node-a"))
		m := New(Config{
			NodeName: "node-a", Namespace: testNamespace,
			Watchdog: wd, Client: c, Reader: c, Logger: logr.Discard(),
			Prober: f.Prober(),
		}, AgentConfig{Mode: watchdoginfo.ModeDisarmed, Generation: 3})

		if m.Lifecycle().State() != watchdoginfo.NodeStateDisarmed {
			t.Errorf("expected lifecycle disarmed, got %q", m.Lifecycle().State())
		}
		if !m.Lifecycle().MaintenanceMode() {
			t.Error("maintenance must be active from the start")
		}
		if m.FencingAllowed() {
			t.Error("fencing must be suppressed while disarmed")
		}
		// The watchdog must be in startup-disarmed mode: starting it
		// must not open the device (fixture state stays inactive).
		setSoftwareRebootForTest(t, "true")
		startCtx, startCancel := context.WithCancel(context.Background())
		defer startCancel()
		go func() { _ = wd.Start(startCtx) }()
		<-wd.Started()
		if wd.Status() != watchdog.Disarmed {
			t.Errorf("expected the device unopened, got status %v", wd.Status())
		}
		if f.Prober().VerifyDisarmed(f.DevDir+"/watchdog0") != watchdoginfo.DisarmVerified {
			t.Error("the device must never have been opened")
		}
	})

	t.Run("mode Disarmed with a running nowayout device adopts the hold", func(t *testing.T) {
		wd, f := fakeSafetyWatchdog(t, watchdoginfo.NowayoutTrue, "active")
		c := fakeClient(t, newNode("node-a"))
		m := New(Config{
			NodeName: "node-a", Namespace: testNamespace,
			Watchdog: wd, Client: c, Reader: c, Logger: logr.Discard(),
			Prober: f.Prober(),
		}, AgentConfig{Mode: watchdoginfo.ModeDisarmed, Generation: 3})

		if m.Lifecycle().State() != watchdoginfo.NodeStateNowayoutHold {
			t.Errorf("expected lifecycle nowayout-hold, got %q", m.Lifecycle().State())
		}
		if !m.Lifecycle().MaintenanceMode() {
			t.Error("hold must suppress fencing")
		}
		// The watchdog adopts the running device (open + feed, no
		// trigger).
		setSoftwareRebootForTest(t, "true")
		startCtx, startCancel := context.WithCancel(context.Background())
		defer startCancel()
		go func() { _ = wd.Start(startCtx) }()
		<-wd.Started()
		if wd.Status() != watchdog.Armed {
			t.Errorf("expected the running device adopted (armed+feeding), got %v", wd.Status())
		}
		if f.Prober().VerifyDisarmed(f.DevDir+"/watchdog0") != watchdoginfo.DisarmStillActive {
			t.Error("the adopted device must still be running")
		}
	})

	t.Run("mode Disarmed with state unknown and nowayout true adopts the hold", func(t *testing.T) {
		// No state attribute in the fixture (exotic driver) + nowayout=1:
		// the device may still be running and can never be stopped -
		// adopt it for hold petting.
		wd, f := fakeSafetyWatchdog(t, watchdoginfo.NowayoutTrue, "")
		c := fakeClient(t, newNode("node-a"))
		m := New(Config{
			NodeName: "node-a", Namespace: testNamespace,
			Watchdog: wd, Client: c, Reader: c, Logger: logr.Discard(),
			Prober: f.Prober(),
		}, AgentConfig{Mode: watchdoginfo.ModeDisarmed, Generation: 3})

		if m.Lifecycle().State() != watchdoginfo.NodeStateNowayoutHold {
			t.Errorf("expected nowayout-hold adoption, got %q", m.Lifecycle().State())
		}
	})

	t.Run("mode Armed with a refusing policy starts unarmed-blocked", func(t *testing.T) {
		wd, f := fakeSafetyWatchdog(t, watchdoginfo.NowayoutTrue, "inactive")
		c := fakeClient(t, newNode("node-a"))
		m := New(Config{
			NodeName: "node-a", Namespace: testNamespace,
			Watchdog: wd, Client: c, Reader: c, Logger: logr.Discard(),
			Prober: f.Prober(),
		}, AgentConfig{
			Mode:           watchdoginfo.ModeArmed,
			NowayoutPolicy: watchdoginfo.PolicyRefuse,
		})

		if m.Lifecycle().State() != watchdoginfo.NodeStateUnarmedBlocked {
			t.Errorf("expected lifecycle unarmed-blocked (nothing armed), got %q", m.Lifecycle().State())
		}
		// Unarmed-blocked is NOT maintenance: the software-reboot
		// fallback must keep reboot capability.
		if m.Lifecycle().MaintenanceMode() {
			t.Error("unarmed-blocked must not suppress fencing (software-reboot fallback stays live)")
		}
		if !m.FencingAllowed() {
			t.Error("fencing must stay available through the software-reboot fallback")
		}
		setSoftwareRebootForTest(t, "true")
		startCtx, startCancel := context.WithCancel(context.Background())
		defer startCancel()
		go func() { _ = wd.Start(startCtx) }()
		<-wd.Started()
		if wd.Status() != watchdog.UnarmedBlocked {
			t.Errorf("expected UnarmedBlocked, got %v", wd.Status())
		}
	})

	t.Run("mode Armed with an allowing policy starts armed", func(t *testing.T) {
		wd, f := fakeSafetyWatchdog(t, watchdoginfo.NowayoutFalse, "inactive")
		c := fakeClient(t, newNode("node-a"))
		m := New(Config{
			NodeName: "node-a", Namespace: testNamespace,
			Watchdog: wd, Client: c, Reader: c, Logger: logr.Discard(),
			Prober: f.Prober(),
		}, AgentConfig{Mode: watchdoginfo.ModeArmed})

		if m.Lifecycle().State() != watchdoginfo.NodeStateArmed {
			t.Errorf("expected lifecycle armed, got %q", m.Lifecycle().State())
		}
		if !m.FencingAllowed() {
			t.Error("fencing must be live while armed")
		}
	})
}

func setSoftwareRebootForTest(t *testing.T, value string) {
	t.Setenv("IS_SOFTWARE_REBOOT_ENABLED", value)
}

func TestReportWritesNodeTruth(t *testing.T) {
	wd, f := fakeSafetyWatchdog(t, watchdoginfo.NowayoutTrue, "active")
	node := newNode("node-a")
	c := fakeClient(t, node)
	recorder := record.NewFakeRecorder(16)

	m := New(Config{
		NodeName: "node-a", Namespace: testNamespace,
		Watchdog: wd, Client: c, Reader: c,
		Recorder: recorder, Logger: logr.Discard(),
		Prober: f.Prober(),
	}, AgentConfig{
		Mode:           watchdoginfo.ModeArmed,
		NowayoutPolicy: watchdoginfo.PolicyWarnAndArm,
		Generation:     42,
	})

	if err := m.report(context.Background()); err != nil {
		t.Fatalf("report failed: %v", err)
	}

	updated := &corev1.Node{}
	if err := c.Get(context.Background(), types.NamespacedName{Name: "node-a"}, updated); err != nil {
		t.Fatalf("failed to get the node: %v", err)
	}
	annotations := updated.Annotations
	if annotations[WatchdogStateAnnotation] != "armed" {
		t.Errorf("unexpected state %q", annotations[WatchdogStateAnnotation])
	}
	if annotations[WatchdogNowayoutAnnotation] != "true" {
		t.Errorf("unexpected nowayout %q", annotations[WatchdogNowayoutAnnotation])
	}
	if annotations[WatchdogObservedGenerationAnnotation] != "42" {
		t.Errorf("unexpected generation %q", annotations[WatchdogObservedGenerationAnnotation])
	}
	if annotations[WatchdogReportTimeAnnotation] == "" {
		t.Error("expected a report timestamp")
	}
	if annotations[WatchdogDeviceAnnotation] == "" {
		t.Error("expected the device path")
	}

	// The SNRWatchdogArmed condition must be present with the right
	// status/reason.
	found := false
	for i := range updated.Status.Conditions {
		cond := &updated.Status.Conditions[i]
		if cond.Type == SNRWatchdogArmedConditionType {
			found = true
			if cond.Status != corev1.ConditionTrue || cond.Reason != ReasonArmed {
				t.Errorf("unexpected condition %s/%s", cond.Status, cond.Reason)
			}
		}
	}
	if !found {
		t.Error("expected the SNRWatchdogArmed condition")
	}

	// The nowayout finding emits a warning event once per generation.
	select {
	case event := <-recorder.Events:
		if !strings.Contains(event, EventReasonWatchdogNowayoutDetected) {
			t.Errorf("expected a nowayout event, got %q", event)
		}
	default:
		t.Error("expected a nowayout-detected event")
	}

	// A second report for the same generation emits no duplicate event.
	if err := m.report(context.Background()); err != nil {
		t.Fatalf("report failed: %v", err)
	}
	select {
	case event := <-recorder.Events:
		t.Errorf("unexpected duplicate event: %q", event)
	default:
	}
}

func TestReconcileAppliesConfig(t *testing.T) {
	wd, f := fakeSafetyWatchdog(t, watchdoginfo.NowayoutFalse, "inactive")
	node := newNode("node-a")
	config := newConfig(v1alpha1.WatchdogModeDisarmed, v1alpha1.WatchdogNowayoutPolicyWarnAndArm)
	c := fakeClient(t, node, config)

	m := New(Config{
		NodeName: "node-a", Namespace: testNamespace,
		Watchdog: wd, Client: c, Reader: c, Logger: logr.Discard(),
		Prober: f.Prober(),
	}, AgentConfig{Mode: watchdoginfo.ModeArmed})

	// Startup: armed.
	if m.Lifecycle().State() != watchdoginfo.NodeStateArmed {
		t.Fatalf("expected armed, got %q", m.Lifecycle().State())
	}

	// Run the lifecycle goroutine so transitions can happen.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = m.Lifecycle().Run(ctx) }()

	// A config change to Disarmed drives the lifecycle and the report.
	_, err := m.Reconcile(ctx, ctrlRequest(testNamespace, v1alpha1.ConfigCRName))
	if err != nil {
		t.Fatalf("reconcile failed: %v", err)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && m.Lifecycle().State() != watchdoginfo.NodeStateDisarmed {
		time.Sleep(10 * time.Millisecond)
	}
	if m.Lifecycle().State() != watchdoginfo.NodeStateDisarmed {
		t.Fatalf("expected disarmed after reconcile, got %q", m.Lifecycle().State())
	}
	if !m.Lifecycle().MaintenanceMode() {
		t.Error("maintenance must be active after the disarm")
	}

	// The transition's OnChange triggers an async report; in production
	// the manager's runnable consumes it. Report explicitly here and
	// verify the node truth.
	if err := m.report(ctx); err != nil {
		t.Fatalf("report failed: %v", err)
	}

	updated := &corev1.Node{}
	if err := c.Get(ctx, types.NamespacedName{Name: "node-a"}, updated); err != nil {
		t.Fatalf("failed to get the node: %v", err)
	}
	if updated.Annotations[WatchdogObservedGenerationAnnotation] != "7" {
		t.Errorf("expected generation 7 echoed, got %q",
			updated.Annotations[WatchdogObservedGenerationAnnotation])
	}
	if updated.Annotations[WatchdogStateAnnotation] != "disarmed" {
		t.Errorf("expected state disarmed, got %q", updated.Annotations[WatchdogStateAnnotation])
	}
}

// v1alpha1Phase is a small helper for the string-typed phase field.
func v1alpha1Phase(p string) *string { return &p }
