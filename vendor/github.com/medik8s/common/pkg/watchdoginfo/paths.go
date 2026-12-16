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

// Paths holds the filesystem locations the Prober reads. Every field is
// injectable so tests (and unusual deployments, e.g. host /dev bind-mounted
// at a non-standard path) can point the prober at the right place.
type Paths struct {
	// SysfsWatchdogClass is the sysfs class directory holding one
	// directory per registered watchdog device (default
	// /sys/class/watchdog).
	SysfsWatchdogClass string
	// SysfsModule is the sysfs module root (default /sys/module). Driver
	// module parameters are read from <SysfsModule>/<driver>/parameters.
	SysfsModule string
	// ProcCmdline is the kernel command line file (default /proc/cmdline).
	ProcCmdline string
	// ProcMisc is the misc-device registry (default /proc/misc). It is
	// used to recognize the watchdog core's legacy misc alias
	// /dev/watchdog (see sysfsDirForDevice).
	ProcMisc string
}

// DefaultPaths returns the production Linux paths.
func DefaultPaths() Paths {
	return Paths{
		SysfsWatchdogClass: "/sys/class/watchdog",
		SysfsModule:        "/sys/module",
		ProcCmdline:        "/proc/cmdline",
		ProcMisc:           "/proc/misc",
	}
}

// Default constants for the production layout.
const (
	// SysfsWatchdogClassPath is the default sysfs watchdog class directory.
	SysfsWatchdogClassPath = "/sys/class/watchdog"
	// SysfsModulePath is the default sysfs module root.
	SysfsModulePath = "/sys/module"
	// ProcCmdlinePath is the default kernel command line file.
	ProcCmdlinePath = "/proc/cmdline"
	// ProcMiscPath is the default misc-device registry.
	ProcMiscPath = "/proc/misc"
)

// miscMajor is the major number of Linux misc character devices.
const miscMajor = 10

// legacyMiscWatchdogName is the name the watchdog core registers its
// legacy misc alias /dev/watchdog under in /proc/misc.
const legacyMiscWatchdogName = "watchdog"
