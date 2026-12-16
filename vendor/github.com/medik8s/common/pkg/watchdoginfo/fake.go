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
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Fixture builds a fake watchdog filesystem layout (a /dev-like directory,
// a /sys/class/watchdog class directory, a /sys/module tree, a /proc/cmdline
// file and a /proc/misc file) inside a temporary directory. It lets every
// probe, verification and discovery path be unit-tested against realistic
// sysfs trees — including multi-device nodes, devices whose effective state
// differs from the module default, missing attributes and conflicting
// sources — without any real watchdog device (never arm the host watchdog
// from tests).
type Fixture struct {
	// Root is the temporary directory backing the whole fake tree.
	Root string
	// DevDir plays the role of /dev (or a bind-mounted host dev dir).
	DevDir string
	// SysfsWatchdogClass plays the role of /sys/class/watchdog.
	SysfsWatchdogClass string
	// SysfsModule plays the role of /sys/module.
	SysfsModule string
	// Cmdline plays the role of /proc/cmdline.
	Cmdline string
	// ProcMisc plays the role of /proc/misc.
	ProcMisc string
}

// NewFixture creates an empty fixture tree.
func NewFixture() (*Fixture, error) {
	root, err := os.MkdirTemp("", "watchdoginfo-fixture-*")
	if err != nil {
		return nil, err
	}
	f := &Fixture{
		Root:               root,
		DevDir:             filepath.Join(root, "dev"),
		SysfsWatchdogClass: filepath.Join(root, "sys", "class", "watchdog"),
		SysfsModule:        filepath.Join(root, "sys", "module"),
		Cmdline:            filepath.Join(root, "proc", "cmdline"),
		ProcMisc:           filepath.Join(root, "proc", "misc"),
	}
	for _, dir := range []string{f.DevDir, f.SysfsWatchdogClass, f.SysfsModule, filepath.Dir(f.Cmdline)} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			f.Cleanup()
			return nil, err
		}
	}
	if err := os.WriteFile(f.Cmdline, []byte("BOOT_IMAGE=(hd0)/vmlinuz root=/dev/sda1 quiet\n"), 0o644); err != nil {
		f.Cleanup()
		return nil, err
	}
	if err := os.WriteFile(f.ProcMisc, []byte(""), 0o644); err != nil {
		f.Cleanup()
		return nil, err
	}
	return f, nil
}

// Cleanup removes the fixture tree.
func (f *Fixture) Cleanup() {
	_ = os.RemoveAll(f.Root)
}

// Paths returns the prober paths pointing at the fixture.
func (f *Fixture) Paths() Paths {
	return Paths{
		SysfsWatchdogClass: f.SysfsWatchdogClass,
		SysfsModule:        f.SysfsModule,
		ProcCmdline:        f.Cmdline,
		ProcMisc:           f.ProcMisc,
	}
}

// SetMiscEntry adds a misc-device line to the fake /proc/misc (e.g. minor
// 130 named "watchdog", the watchdog core's legacy alias).
func (f *Fixture) SetMiscEntry(minor int, name string) error {
	return os.WriteFile(f.ProcMisc, []byte(fmt.Sprintf("%d %s\n", minor, name)), 0o644)
}

// EnsureCoreModuleLoaded creates the fake /sys/module/watchdog directory so
// the prober sees the watchdog core module as loaded (required for the
// legacy misc-alias mapping).
func (f *Fixture) EnsureCoreModuleLoaded() error {
	return os.MkdirAll(filepath.Join(f.SysfsModule, coreModuleName), 0o755)
}

// Prober returns a prober bound to the fixture.
func (f *Fixture) Prober() *Prober {
	return NewProberWithPaths(f.Paths())
}

// DeviceSpec describes one fake watchdog device.
type DeviceSpec struct {
	// Name is the sysfs device name, e.g. "watchdog0". Required.
	Name string
	// Nowayout is the content of the nowayout attribute ("0"/"1").
	// Empty omits the attribute entirely (kernel < 5.6 or exotic driver).
	Nowayout string
	// State is the content of the state attribute ("active"/"inactive").
	// Empty omits the attribute entirely.
	State string
	// Identity is the driver identity string (e.g. "softdog"). Empty
	// omits the attribute.
	Identity string
	// Dev is the "major:minor" device number (e.g. "10:130"). Empty
	// omits the attribute.
	Dev string
	// DevNode creates a regular file under DevDir with this name (e.g.
	// "watchdog0"). Empty creates no device node.
	DevNode string
	// DevNodeMajor/DevNodeMinor make the prober's injected statDevice
	// report this character-device number for DevNode (regular files
	// cannot carry a real device number).
	DevNodeMajor int
	DevNodeMinor int
	// SymlinkFrom creates a symlink in DevDir with this name pointing at
	// DevNode (e.g. "watchdog" -> "watchdog0").
	SymlinkFrom string
}

// AddDevice adds one fake watchdog device to the fixture. The sysfs class
// entry is a SYMLINK to a backing directory, exactly like real sysfs
// (/sys/class/watchdog/watchdogN -> ../../devices/...), so the prober's
// symlink-following behavior is exercised by every test.
func (f *Fixture) AddDevice(spec DeviceSpec) error {
	if !watchdogNameRegexp.MatchString(spec.Name) {
		return fmt.Errorf("invalid device name %q", spec.Name)
	}
	backing := filepath.Join(f.Root, "backing", spec.Name)
	if err := os.MkdirAll(backing, 0o755); err != nil {
		return err
	}
	write := func(name, content string) error {
		if content == "" {
			return nil
		}
		return os.WriteFile(filepath.Join(backing, name), []byte(content+"\n"), 0o644)
	}
	if err := write(nowayoutFileName, spec.Nowayout); err != nil {
		return err
	}
	if err := write(stateFileName, spec.State); err != nil {
		return err
	}
	if err := write(identityFileName, spec.Identity); err != nil {
		return err
	}
	if err := write(devFileName, spec.Dev); err != nil {
		return err
	}

	// The class entry is a symlink to the backing directory (real-sysfs
	// shape; DirEntry.IsDir() is false for it).
	link := filepath.Join(f.SysfsWatchdogClass, spec.Name)
	if _, err := os.Lstat(link); err == nil {
		if err := os.Remove(link); err != nil {
			return err
		}
	}
	if err := os.Symlink(backing, link); err != nil {
		return err
	}

	if spec.DevNode != "" {
		if err := os.WriteFile(filepath.Join(f.DevDir, spec.DevNode), nil, 0o600); err != nil {
			return err
		}
		if spec.SymlinkFrom != "" {
			if err := os.Symlink(spec.DevNode, filepath.Join(f.DevDir, spec.SymlinkFrom)); err != nil {
				return err
			}
		}
	}
	return nil
}

// resolveSysfs resolves a fixture sysfs class entry to its backing
// directory (the entries are symlinks, like real sysfs).
func (f *Fixture) resolveSysfs(device string) (string, error) {
	link := filepath.Join(f.SysfsWatchdogClass, device)
	return filepath.EvalSymlinks(link)
}

// SetModuleParam writes a module parameter, e.g. driver "softdog" with
// value "Y" (bool module params are exposed as Y/N).
// Module parameter files are read-only fixtures (no state transitions
// needed there).
func (f *Fixture) SetModuleParam(driver, value string) error {
	dir := filepath.Join(f.SysfsModule, driver, moduleParamsSubPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, nowayoutFileName), []byte(value+"\n"), 0o444)
}

// SetCmdline replaces the fake kernel command line.
func (f *Fixture) SetCmdline(cmdline string) error {
	return os.WriteFile(f.Cmdline, []byte(cmdline+"\n"), 0o644)
}

// SetSysfsAttribute overwrites or removes a raw attribute of a device
// directory (content "" removes the file). The write goes to the backing
// directory (the class entry is a symlink, like real sysfs). Useful for
// fault injection.
func (f *Fixture) SetSysfsAttribute(device, name, content string) error {
	backing, err := f.resolveSysfs(device)
	if err != nil {
		return err
	}
	if content == "" {
		return os.Remove(filepath.Join(backing, name))
	}
	return os.WriteFile(filepath.Join(backing, name), []byte(content+"\n"), 0o644)
}

// ChmodSysfsAttribute makes a raw attribute unreadable (permission denied).
func (f *Fixture) ChmodSysfsAttribute(device, name string, mode os.FileMode) error {
	backing, err := f.resolveSysfs(device)
	if err != nil {
		return err
	}
	return os.Chmod(filepath.Join(backing, name), mode)
}

// FakeStatDevice returns a statDeviceFunc that reports the given character
// device number for the fixture device node carrying the given name, and
// fails for everything else (simulating "not a character device" for
// regular fixture files).
func (f *Fixture) FakeStatDevice(name string, major, minor int) statDeviceFunc {
	return func(path string) (deviceNumber, error) {
		if filepath.Base(path) == name {
			return deviceNumber{major: uint64(major), minor: uint64(minor)}, nil
		}
		info, err := os.Stat(path)
		if err != nil {
			return deviceNumber{}, err
		}
		if info.Mode()&os.ModeCharDevice == 0 {
			return deviceNumber{}, fmt.Errorf("%s is not a character device", path)
		}
		return deviceNumber{}, fmt.Errorf("unexpected character device in fixture: %s", path)
	}
}

// FakeDevice implements the Device interface backed by a Fixture, for
// lifecycle tests. It simulates the kernel's close semantics:
//
//   - MagicClose flips the fixture state to "inactive" (a normal device
//     stopped) unless the fixture says the device is nowayout, in which
//     case the state stays "active" (nothing stops a nowayout device).
//   - Arm flips the state to "active".
//   - Pet counts pets.
//
// All operations are recorded so tests can assert on the exact command
// sequence (e.g. that a hold keeps petting and a disarm does not).
type FakeDevice struct {
	mutex   sync.Mutex
	fixture *Fixture
	// DeviceName is the sysfs name of the backing device (e.g.
	// "watchdog0").
	DeviceName string
	// DeviceNode is the device node path the lifecycle verifies against.
	DeviceNode string
	// Open reports whether the device is currently held open.
	Open bool
	// Pets counts Pet calls.
	Pets int
	// ArmErr, MagicCloseErr and PetErr, when set, are returned by the
	// respective operations (fault injection).
	ArmErr        error
	MagicCloseErr error
	PetErr        error
	// Interval is the PetInterval reported to the lifecycle.
	Interval time.Duration
}

// NewFakeDevice creates a fake device backed by the fixture's device
// DeviceName, with the device node available at DevDir/<node>.
func NewFakeDevice(fixture *Fixture, deviceName, deviceNode string) (*FakeDevice, error) {
	return &FakeDevice{
		fixture:    fixture,
		DeviceName: deviceName,
		DeviceNode: deviceNode,
		Interval:   50 * time.Millisecond,
	}, nil
}

// Arm implements Device.Arm.
func (d *FakeDevice) Arm() error {
	d.mutex.Lock()
	defer d.mutex.Unlock()
	if d.ArmErr != nil {
		return d.ArmErr
	}
	d.Open = true
	_ = d.fixture.SetSysfsAttribute(d.DeviceName, stateFileName, "active")
	return nil
}

// MagicClose implements Device.MagicClose: a normal device stops (state
// -> inactive); a nowayout device keeps running (state stays active). The
// state attribute is only written when it already exists, so fixtures
// simulating exotic drivers without a state attribute keep it absent.
func (d *FakeDevice) MagicClose() error {
	d.mutex.Lock()
	defer d.mutex.Unlock()
	if d.MagicCloseErr != nil {
		return d.MagicCloseErr
	}
	d.Open = false
	statePath := filepath.Join(d.fixture.SysfsWatchdogClass, d.DeviceName, stateFileName)
	if _, err := os.Stat(statePath); err != nil {
		// No state attribute: nothing to update (exotic driver).
		return nil
	}
	nowayoutRaw, err := readTrimmed(filepath.Join(d.fixture.SysfsWatchdogClass, d.DeviceName, nowayoutFileName))
	if err == nil && strings.TrimSpace(nowayoutRaw) == "1" {
		// nowayout: nothing stops the device.
		return nil
	}
	_ = d.fixture.SetSysfsAttribute(d.DeviceName, stateFileName, "inactive")
	return nil
}

// Pet implements Device.Pet.
func (d *FakeDevice) Pet() error {
	d.mutex.Lock()
	defer d.mutex.Unlock()
	d.Pets++
	return d.PetErr
}

// PetInterval implements Device.PetInterval.
func (d *FakeDevice) PetInterval() time.Duration {
	return d.Interval
}

// State returns the current fixture state attribute value.
func (d *FakeDevice) State() string {
	raw, err := readTrimmed(filepath.Join(d.fixture.SysfsWatchdogClass, d.DeviceName, stateFileName))
	if err != nil {
		return ""
	}
	return raw
}

// PetsTotal returns the number of pets so far (thread-safe).
func (d *FakeDevice) PetsTotal() int {
	d.mutex.Lock()
	defer d.mutex.Unlock()
	return d.Pets
}

// IsOpen reports whether the device is held open (thread-safe).
func (d *FakeDevice) IsOpen() bool {
	d.mutex.Lock()
	defer d.mutex.Unlock()
	return d.Open
}

// ensure the fixture helpers keep using strconv consistently.
var _ = strconv.Itoa
