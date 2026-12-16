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
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/medik8s/common/pkg/watchdoginfo"

	ctrl "sigs.k8s.io/controller-runtime"
)

// readFileStat checks whether a path exists (small os.Stat wrapper to keep
// the fake's imports tidy).
func readFileStat(path string) (os.FileInfo, error) {
	return os.Stat(path)
}

// readFileTrimmed reads and trims a file (os.ReadFile wrapper).
func readFileTrimmed(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(data)), nil
}

const (
	fakeTimeout = 1 * time.Second
)

type FakeWatchdog interface {
	Watchdog
	Reset()
}

// FakeSafetyWatchdog is a fake watchdog carrying the watchdog-safety
// surface (arming gate, startup maintenance modes, fencing gate and the
// attachable maintenance lifecycle), for agent-side wiring tests.
type FakeSafetyWatchdog interface {
	FakeWatchdog
	SafetyController
	// SetSysfsFixture wires a watchdoginfo.Fixture: start/disarm then
	// simulate the kernel close semantics against the fixture's state
	// attribute (a normal device stops on the magic close, a nowayout
	// device keeps running).
	SetSysfsFixture(fixture *watchdoginfo.Fixture, deviceName string)
}

// fakeWatchdogImpl provides the fake implementation of the watchdogImpl interface for tests
type fakeWatchdogImpl struct {
	IsStartSuccessful bool
	*synchronizedWatchdog

	// fixture + fixtureDevice optionally simulate the kernel device
	// semantics against a sysfs fixture tree.
	fixture       *watchdoginfo.Fixture
	fixtureDevice string
}

func NewFake(isStartSuccessful bool) FakeWatchdog {
	return NewFakeWithSafety(isStartSuccessful, nil, nil)
}

// NewFakeWithSafety creates a fake watchdog carrying watchdog-safety
// findings (resolved device path + nowayout probe result) and an optional
// prober, for agent-side wiring tests of the arming gate and the
// maintenance lifecycle.
func NewFakeWithSafety(isStartSuccessful bool, safety *SafetyInfo, prober *watchdoginfo.Prober) FakeSafetyWatchdog {
	fakeWDImpl := &fakeWatchdogImpl{IsStartSuccessful: isStartSuccessful}
	syncedWD := newSyncedWithSafety(ctrl.Log.WithName("fake watchdog"), fakeWDImpl, safety)
	syncedWD.prober = prober
	fakeWDImpl.synchronizedWatchdog = syncedWD
	return fakeWDImpl
}

// SetSysfsFixture implements FakeSafetyWatchdog.
func (f *fakeWatchdogImpl) SetSysfsFixture(fixture *watchdoginfo.Fixture, deviceName string) {
	f.fixture = fixture
	f.fixtureDevice = deviceName
}

// fixtureStatePath returns the fixture state attribute path.
func (f *fakeWatchdogImpl) fixtureStatePath() string {
	return filepath.Join(f.fixture.SysfsWatchdogClass, f.fixtureDevice, "state")
}

// setFixtureState flips the fixture state attribute (kernel simulation).
func (f *fakeWatchdogImpl) setFixtureState(state string) {
	if f.fixture == nil {
		return
	}
	// Only manage the attribute when it exists (exotic-driver fixtures
	// keep it absent).
	if _, err := readFileStat(f.fixtureStatePath()); err != nil {
		return
	}
	_ = f.fixture.SetSysfsAttribute(f.fixtureDevice, "state", state)
}

func (f *fakeWatchdogImpl) start() (*time.Duration, error) {
	if !f.IsStartSuccessful {
		return nil, errors.New("fakeWatchdogImpl crash on start")
	}
	f.setFixtureState("active")
	t := fakeTimeout
	return &t, nil
}

func (f *fakeWatchdogImpl) feed() error {
	return nil
}

func (f *fakeWatchdogImpl) disarm() error {
	if f.fixture == nil {
		return nil
	}
	nowayout, err := readFileTrimmed(filepath.Join(f.fixture.SysfsWatchdogClass, f.fixtureDevice, "nowayout"))
	if err == nil && strings.TrimSpace(nowayout) == "1" {
		// A nowayout device cannot be stopped.
		return nil
	}
	f.setFixtureState("inactive")
	return nil
}

func (f *fakeWatchdogImpl) Reset() {
	swd := f.synchronizedWatchdog
	swd.mutex.Lock()
	defer swd.mutex.Unlock()
	if swd.status != Armed {
		swd.stop()
		swd.status = Armed
		swd.startFeeding()
	}
}
