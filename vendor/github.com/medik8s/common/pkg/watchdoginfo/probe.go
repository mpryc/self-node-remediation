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
	"regexp"
	"strconv"
	"strings"
	"syscall"
)

// deviceNumber identifies a character device by its major:minor number, the
// identity shared by the /dev node and the sysfs "dev" attribute.
type deviceNumber struct {
	major uint64
	minor uint64
}

// statDeviceFunc returns the device number of a character device node. It is
// a field of Prober so tests can simulate character devices (creating real
// ones requires CAP_MKNOD).
type statDeviceFunc func(path string) (deviceNumber, error)

// watchdogNameRegexp matches sysfs/device names like "watchdog0".
var watchdogNameRegexp = regexp.MustCompile(`^watchdog[0-9]+$`)

// nowayoutFileName is the per-device sysfs attribute that reports the
// effective nowayout state (kernel >= 5.6). It is the only authoritative
// source for the probe result.
const nowayoutFileName = "nowayout"

// identityFileName is the per-device sysfs attribute holding the driver
// identity string (e.g. "softdog", "i6300esb").
const identityFileName = "identity"

// stateFileName is the per-device sysfs attribute holding "active" or
// "inactive" (kernel >= 4.9).
const stateFileName = "state"

// devFileName is the per-device sysfs attribute holding "major:minor".
const devFileName = "dev"

// moduleParamsSubPath is appended to <SysfsModule>/<driver> to reach the
// module's parameters directory.
const moduleParamsSubPath = "parameters"

// coreModuleName is the watchdog core module name; its nowayout parameter is
// the default for drivers that do not override it (CONFIG_WATCHDOG_NOWAYOUT).
const coreModuleName = "watchdog"

// cmdlineParam is the kernel command line parameter controlling the watchdog
// core default (watchdog.nowayout=1|0).
const cmdlineParam = "watchdog.nowayout"

// diagnosticAbsent marks a diagnostic source that is missing or unreadable.
const diagnosticAbsent = "(absent)"

// Prober performs read-only watchdog introspection. It is safe for
// concurrent use and holds no cached state: every probe re-reads the
// filesystem so callers always observe the device they are about to open.
//
// The prober never opens a watchdog device node (RHWA-1068): probing can
// never disturb an existing holder of a device.
type Prober struct {
	paths      Paths
	statDevice statDeviceFunc
}

// NewProber returns a prober reading the default production paths.
func NewProber() *Prober {
	return NewProberWithPaths(DefaultPaths())
}

// NewProberWithPaths returns a prober reading the given paths. Empty fields
// fall back to the defaults, so callers only override what they need.
func NewProberWithPaths(paths Paths) *Prober {
	defaults := DefaultPaths()
	if paths.SysfsWatchdogClass == "" {
		paths.SysfsWatchdogClass = defaults.SysfsWatchdogClass
	}
	if paths.SysfsModule == "" {
		paths.SysfsModule = defaults.SysfsModule
	}
	if paths.ProcCmdline == "" {
		paths.ProcCmdline = defaults.ProcCmdline
	}
	if paths.ProcMisc == "" {
		paths.ProcMisc = defaults.ProcMisc
	}
	return &Prober{paths: paths, statDevice: linuxStatDevice}
}

// Paths returns the paths this prober reads (useful for logging and tests).
func (p *Prober) Paths() Paths { return p.paths }

// Nowayout is the result of probing a single watchdog device.
type Nowayout struct {
	// Value is the tri-state probe result. It is decided exclusively by
	// the per-device sysfs attribute; diagnostics below never influence
	// it.
	Value NowayoutValue
	// Device is the device node path that was probed (as given).
	Device string
	// SysfsPath is the resolved sysfs directory of the device, or empty
	// when the device could not be mapped into sysfs.
	SysfsPath string
	// Diagnostics collects the diagnostic-only sources (module parameter,
	// core default, kernel command line) plus any errors and notes, so a
	// human can interpret the finding. Diagnostics never decide Value.
	Diagnostics Diagnostics
}

// Diagnostics holds the diagnostic-only nowayout sources. These are
// init-time defaults for device registration, not the effective state of an
// already-registered device, so they are reported to aid interpretation but
// never decide the probe result.
type Diagnostics struct {
	// Driver is the identity string from sysfs (e.g. "softdog"), or
	// "(absent)" when unreadable.
	Driver string
	// ModuleParam is the value of /sys/module/<driver>/parameters/nowayout
	// ("true"/"false"), or "(absent)".
	ModuleParam string
	// CoreDefault is the value of /sys/module/watchdog/parameters/nowayout
	// ("true"/"false"), or "(absent)".
	CoreDefault string
	// KernelCmdline is the value of watchdog.nowayout= from the kernel
	// command line ("true"/"false"), or "(absent)".
	KernelCmdline string
	// Errors lists errors encountered while probing (unreadable files
	// etc.). Presence of an error never implies a particular Value.
	Errors []string
	// Notes lists human-readable observations, e.g. a module parameter
	// disagreeing with the authoritative value.
	Notes []string
}

// String renders the diagnostics for logs, events and condition messages.
func (d Diagnostics) String() string {
	return fmt.Sprintf("driver=%s module-param=%s core-default=%s kernel-cmdline=%s",
		d.Driver, d.ModuleParam, d.CoreDefault, d.KernelCmdline)
}

// ProbeNowayout probes the effective nowayout state of the watchdog device
// node at the given path (e.g. /dev/watchdog, /dev/watchdog1, or a softdog
// fallback path).
//
// The result is decided exclusively by the per-device sysfs attribute
// <SysfsWatchdogClass>/watchdogN/nowayout:
//
//   - reads "1"  -> NowayoutTrue
//   - reads "0"  -> NowayoutFalse
//   - missing, unreadable or unparseable -> NowayoutUnknown
//
// Module parameters, the watchdog core default and the kernel command line
// are collected into Diagnostics but never decide the result, and
// nowayout=false is never inferred from an absent parameter. A device that
// cannot be mapped into sysfs yields NowayoutUnknown.
//
// The probe is strictly read-only and never opens the device.
func (p *Prober) ProbeNowayout(device string) Nowayout {
	result := Nowayout{
		Value:  NowayoutUnknown,
		Device: device,
	}

	sysfsDir, err := p.sysfsDirForDevice(device)
	if err != nil {
		result.Diagnostics.Errors = append(result.Diagnostics.Errors, err.Error())
	}
	if sysfsDir == "" {
		result.Diagnostics.Errors = append(result.Diagnostics.Errors,
			fmt.Sprintf("could not map device %q to a sysfs watchdog directory", device))
		// Diagnostics that do not need the per-device sysfs dir are still
		// collected below, best effort.
	}
	result.SysfsPath = sysfsDir

	if sysfsDir != "" {
		// The authoritative source: the per-device sysfs attribute.
		raw, err := readTrimmed(filepath.Join(sysfsDir, nowayoutFileName))
		if err != nil {
			result.Diagnostics.Errors = append(result.Diagnostics.Errors,
				fmt.Sprintf("reading authoritative nowayout attribute: %v", err))
		} else {
			switch raw {
			case "1":
				result.Value = NowayoutTrue
			case "0":
				result.Value = NowayoutFalse
			default:
				result.Diagnostics.Errors = append(result.Diagnostics.Errors,
					fmt.Sprintf("authoritative nowayout attribute has unexpected value %q", raw))
			}
		}

		// Driver identity (diagnostic; also used to locate the module
		// parameter below).
		if identity, err := readTrimmed(filepath.Join(sysfsDir, identityFileName)); err != nil {
			result.Diagnostics.Driver = diagnosticAbsent
		} else {
			result.Diagnostics.Driver = identity
		}
	}

	result.Diagnostics.CoreDefault = p.readDiagnostic(
		filepath.Join(p.paths.SysfsModule, coreModuleName, moduleParamsSubPath, nowayoutFileName))
	result.Diagnostics.KernelCmdline = p.readCmdlineParam()

	if result.Diagnostics.Driver != "" && result.Diagnostics.Driver != diagnosticAbsent {
		result.Diagnostics.ModuleParam = p.readDiagnostic(
			filepath.Join(p.paths.SysfsModule, result.Diagnostics.Driver, moduleParamsSubPath, nowayoutFileName))
	}

	result.addDiagnosticNotes()
	return result
}

// addDiagnosticNotes records interesting discrepancies without ever
// changing Value.
func (n *Nowayout) addDiagnosticNotes() {
	// Note a disagreement between the authoritative value and the
	// diagnostic sources: it is legitimate (e.g. the module parameter was
	// changed after the device was registered, or a driver overrides the
	// core default per device) but worth surfacing for humans.
	if n.Value == NowayoutTrue && (n.Diagnostics.ModuleParam == "false" || n.Diagnostics.CoreDefault == "false") {
		n.Diagnostics.Notes = append(n.Diagnostics.Notes,
			"effective nowayout=true differs from one of the diagnostic defaults; the per-device sysfs attribute is authoritative")
	}
	if n.Value == NowayoutFalse && (n.Diagnostics.ModuleParam == "true" || n.Diagnostics.CoreDefault == "true" ||
		n.Diagnostics.KernelCmdline == "true") {
		n.Diagnostics.Notes = append(n.Diagnostics.Notes,
			"effective nowayout=false differs from one of the diagnostic defaults; the per-device sysfs attribute is authoritative")
	}
}

// readDiagnostic reads a bool-style kernel module parameter ("Y"/"N",
// "1"/"0"), normalizing to "true"/"false", or "(absent)" when missing or
// unreadable.
func (p *Prober) readDiagnostic(path string) string {
	raw, err := readTrimmed(path)
	if err != nil {
		return diagnosticAbsent
	}
	switch strings.ToUpper(raw) {
	case "Y", "1", "TRUE":
		return "true"
	case "N", "0", "FALSE":
		return "false"
	default:
		return diagnosticAbsent
	}
}

// readCmdlineParam extracts watchdog.nowayout=1|0 from the kernel command
// line, normalizing to "true"/"false", or "(absent)".
func (p *Prober) readCmdlineParam() string {
	raw, err := readTrimmed(p.paths.ProcCmdline)
	if err != nil {
		return diagnosticAbsent
	}
	for _, token := range strings.Fields(raw) {
		if !strings.HasPrefix(token, cmdlineParam+"=") {
			continue
		}
		switch strings.TrimPrefix(token, cmdlineParam+"=") {
		case "1", "true":
			return "true"
		case "0", "false":
			return "false"
		default:
			return diagnosticAbsent
		}
	}
	return diagnosticAbsent
}

// VerifyDisarmed verifies, by reading the per-device sysfs state attribute,
// whether the watchdog device at the given path is actually stopped. It is
// the ONLY accepted evidence of a successful disarm: close(2) alone never
// counts, because a nowayout device closes "successfully" while still
// running.
//
//   - state reads "inactive" -> DisarmVerified (positive evidence; the only
//     result that ever counts as disarmed)
//   - state reads "active"   -> DisarmStillActive (the authoritative
//     nowayout-hold detector)
//   - attribute missing/unreadable/unparseable -> DisarmUnknown (exotic or
//     out-of-tree drivers; graceful, never a success)
//
// The read is strictly read-only and never opens the device.
func (p *Prober) VerifyDisarmed(device string) DisarmVerification {
	sysfsDir, err := p.sysfsDirForDevice(device)
	if err != nil || sysfsDir == "" {
		return DisarmUnknown
	}
	raw, err := readTrimmed(filepath.Join(sysfsDir, stateFileName))
	if err != nil {
		return DisarmUnknown
	}
	switch raw {
	case "inactive":
		return DisarmVerified
	case "active":
		return DisarmStillActive
	default:
		return DisarmUnknown
	}
}

// DeviceInfo pairs a watchdog device node with its sysfs directory.
type DeviceInfo struct {
	// DevicePath is the device node path, e.g. /dev/watchdog0.
	DevicePath string
	// SysfsPath is the mapped sysfs directory, e.g.
	// /sys/class/watchdog/watchdog0, or empty when no mapping exists.
	SysfsPath string
}

// DiscoverDevices enumerates the watchdog device nodes present in devDir
// (typically /dev, or a bind-mounted host dev directory such as /host-dev)
// and maps each to its sysfs directory. Symlinks (e.g. /dev/watchdog ->
// /dev/watchdog0) are resolved; the returned DevicePath is the symlink path
// as found, because that is the path callers pass around. Devices that
// cannot be mapped into sysfs are still listed with an empty SysfsPath —
// probing them yields the unknown states.
func (p *Prober) DiscoverDevices(devDir string) ([]DeviceInfo, error) {
	if devDir == "" {
		return nil, fmt.Errorf("device directory cannot be empty")
	}
	entries, err := os.ReadDir(devDir)
	if err != nil {
		return nil, fmt.Errorf("failed to list device directory %s: %w", devDir, err)
	}

	devices := []DeviceInfo{}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, "watchdog") {
			continue
		}
		// Accept "watchdog" itself (often a symlink to watchdog0),
		// "watchdogN", and reject names like "watchdogctl".
		if name != "watchdog" && !watchdogNameRegexp.MatchString(name) {
			continue
		}
		devicePath := filepath.Join(devDir, name)
		sysfsDir, err := p.sysfsDirForDevice(devicePath)
		if err != nil {
			// Unmappable devices are reported, not hidden: an empty
			// SysfsPath means the probes will return unknown.
			sysfsDir = ""
		}
		devices = append(devices, DeviceInfo{
			DevicePath: devicePath,
			SysfsPath:  sysfsDir,
		})
	}
	return devices, nil
}

// sysfsDirForDevice maps a device node path to its sysfs directory.
//
// Resolution order:
//
//  1. Symlinks are resolved (filepath.EvalSymlinks); the resolved basename
//     "watchdogN" is checked against <SysfsWatchdogClass>/watchdogN. When
//     both the device node and the sysfs directory expose device numbers
//     (real character devices), they must match — otherwise the mapping is
//     rejected.
//  2. Otherwise the device's major:minor is matched against every
//     <SysfsWatchdogClass>/watchdog*/dev attribute (handles device nodes
//     with arbitrary names, e.g. /dev/watchdog as a real character device).
//
// An empty string is returned when no mapping can be established; the
// probes then report the unknown states.
func (p *Prober) sysfsDirForDevice(device string) (string, error) {
	if device == "" {
		return "", fmt.Errorf("device path is empty")
	}

	resolved, err := filepath.EvalSymlinks(device)
	if err != nil {
		return "", fmt.Errorf("failed to resolve device %q: %w", device, err)
	}

	// Attempt 1: name-based (watchdogN), confirmed by device number when
	// both sides expose one.
	if base := filepath.Base(resolved); watchdogNameRegexp.MatchString(base) {
		candidate := filepath.Join(p.paths.SysfsWatchdogClass, base)
		if info, err := os.Stat(candidate); err == nil && info.IsDir() {
			if p.deviceNumbersAgree(resolved, candidate) {
				return candidate, nil
			}
			// Numbers disagree: the name match is a coincidence
			// (e.g. a fixture or a re-created device). Fall through
			// to the major:minor scan.
		}
	}

	// Attempt 2: major:minor scan over the sysfs class.
	num, statErr := p.statDevice(resolved)
	if statErr != nil {
		return "", fmt.Errorf("failed to stat device %q: %w", resolved, statErr)
	}
	sysfsEntries, err := p.sysfsWatchdogEntries()
	if err != nil {
		return "", fmt.Errorf("failed to list sysfs watchdog class %s: %w", p.paths.SysfsWatchdogClass, err)
	}
	for _, entry := range sysfsEntries {
		sysNum, err := p.readSysfsDevNumber(filepath.Join(p.paths.SysfsWatchdogClass, entry))
		if err != nil {
			continue
		}
		if sysNum == num {
			return filepath.Join(p.paths.SysfsWatchdogClass, entry), nil
		}
	}

	// Attempt 3: the watchdog core's legacy misc alias. The core
	// registers the misc device /dev/watchdog (major 10, name "watchdog"
	// in /proc/misc) for the FIRST registered watchdog - the same
	// underlying device as the sysfs watchdogN entry with the lowest
	// index (kernel Documentation/watchdog/watchdog-api.rst). Softdog is
	// the canonical example: it exposes both /dev/watchdog0 and the misc
	// /dev/watchdog, and holders of either keep the very same countdown
	// alive. Mapping the misc alias to that sysfs entry is kernel
	// semantics, not inference; anything else (a random misc node, an
	// absent core module) still yields no mapping.
	if sysfsDir, ok := p.legacyMiscWatchdogDir(resolved, num); ok {
		return sysfsDir, nil
	}

	return "", fmt.Errorf("no sysfs watchdog directory matches device %q", device)
}

// legacyMiscWatchdogDir maps the watchdog core's legacy misc alias
// /dev/watchdog to the sysfs directory of the first-registered watchdog
// device. ok is false unless the evidence is conclusive: the device is a
// misc device whose /proc/misc name is "watchdog" AND the watchdog core
// module is loaded AND a sysfs watchdog class exists.
func (p *Prober) legacyMiscWatchdogDir(devicePath string, num deviceNumber) (string, bool) {
	if num.major != miscMajor {
		return "", false
	}
	miscName, err := p.procMiscName(num.minor)
	if err != nil || miscName != legacyMiscWatchdogName {
		return "", false
	}
	// The legacy alias is registered by the watchdog core; require it.
	if _, err := os.Stat(filepath.Join(p.paths.SysfsModule, coreModuleName)); err != nil {
		return "", false
	}
	sysfsEntries, err := p.sysfsWatchdogEntries()
	if err != nil {
		return "", false
	}
	lowest := ""
	for _, entry := range sysfsEntries {
		if lowest == "" || entry < lowest {
			lowest = entry
		}
	}
	if lowest == "" {
		return "", false
	}
	return filepath.Join(p.paths.SysfsWatchdogClass, lowest), true
}

// sysfsWatchdogEntries lists the watchdogN entries in the sysfs class
// directory, sorted by name. Real sysfs entries are SYMLINKS into
// /sys/devices (os.ReadDir DirEntry.IsDir() is false for them), so the
// entries are validated with os.Stat, which follows the symlinks.
func (p *Prober) sysfsWatchdogEntries() ([]string, error) {
	dirEntries, err := os.ReadDir(p.paths.SysfsWatchdogClass)
	if err != nil {
		return nil, err
	}
	names := []string{}
	for _, entry := range dirEntries {
		name := entry.Name()
		if !watchdogNameRegexp.MatchString(name) {
			continue
		}
		if info, err := os.Stat(filepath.Join(p.paths.SysfsWatchdogClass, name)); err != nil || !info.IsDir() {
			continue
		}
		names = append(names, name)
	}
	return names, nil
}

// procMiscName looks up the name of a misc device (major 10) by its minor
// number in /proc/misc.
func (p *Prober) procMiscName(minor uint64) (string, error) {
	raw, err := readTrimmed(p.paths.ProcMisc)
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 {
			m, err := strconv.ParseUint(fields[0], 10, 64)
			if err == nil && m == minor {
				return fields[1], nil
			}
		}
	}
	return "", fmt.Errorf("minor %d not found in %s", minor, p.paths.ProcMisc)
}

// deviceNumbersAgree reports whether the device node and the sysfs directory
// describe the same character device. When either side does not expose a
// device number (e.g. fixture regular files in tests, or exotic sysfs), the
// name-based mapping is accepted (true).
func (p *Prober) deviceNumbersAgree(devicePath, sysfsDir string) bool {
	sysNum, sysErr := p.readSysfsDevNumber(sysfsDir)
	if sysErr != nil {
		// No readable sysfs dev attribute: accept the name mapping.
		return true
	}
	devNum, devErr := p.statDevice(devicePath)
	if devErr != nil {
		// Not a character device (fixture file): accept the name
		// mapping.
		return true
	}
	return sysNum == devNum
}

// readSysfsDevNumber parses the "major:minor" dev attribute of a sysfs
// watchdog directory.
func (p *Prober) readSysfsDevNumber(sysfsDir string) (deviceNumber, error) {
	raw, err := readTrimmed(filepath.Join(sysfsDir, devFileName))
	if err != nil {
		return deviceNumber{}, err
	}
	parts := strings.SplitN(raw, ":", 2)
	if len(parts) != 2 {
		return deviceNumber{}, fmt.Errorf("unexpected dev attribute %q in %s", raw, sysfsDir)
	}
	major, err := strconv.ParseUint(parts[0], 10, 64)
	if err != nil {
		return deviceNumber{}, fmt.Errorf("parsing major of dev attribute %q: %w", raw, err)
	}
	minor, err := strconv.ParseUint(parts[1], 10, 64)
	if err != nil {
		return deviceNumber{}, fmt.Errorf("parsing minor of dev attribute %q: %w", raw, err)
	}
	return deviceNumber{major: major, minor: minor}, nil
}

// linuxStatDevice returns the major:minor of a character device node. It
// returns an error for any other file type, so name-based fixture files
// never produce bogus device numbers.
func linuxStatDevice(path string) (deviceNumber, error) {
	info, err := os.Stat(path)
	if err != nil {
		return deviceNumber{}, err
	}
	if info.Mode()&os.ModeCharDevice == 0 {
		return deviceNumber{}, fmt.Errorf("%s is not a character device", path)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return deviceNumber{}, fmt.Errorf("unsupported stat result type %T for %s", info.Sys(), path)
	}
	// Linux device number encoding (equivalent to golang.org/x/sys/unix
	// Major/Minor).
	rdev := uint64(st.Rdev)
	major := ((rdev >> 8) & 0xfff) | ((rdev >> 32) & ^uint64(0xfff))
	minor := (rdev & 0xff) | ((rdev >> 12) & ^uint64(0xff))
	return deviceNumber{major: major, minor: minor}, nil
}

// readTrimmed reads a file and trims surrounding whitespace (sysfs values
// are newline-terminated).
func readTrimmed(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(data)), nil
}
