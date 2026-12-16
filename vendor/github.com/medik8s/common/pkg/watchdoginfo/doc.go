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

// Package watchdoginfo provides read-only introspection of Linux kernel
// watchdog devices, plus the shared reporting model used by the medik8s
// remediators (Self Node Remediation and Storage Based Remediation) for
// watchdog safety: nowayout detection, disarm verification, status
// aggregation and the maintenance-mode ("live disarm") lifecycle.
//
// # Kernel semantics (the reason this package exists)
//
// Once a process opens a watchdog device and writes to it, the kernel starts
// a reboot countdown that the holder must keep resetting ("petting"). What
// happens when the holder goes away depends on the device's nowayout
// configuration:
//
//   - nowayout=0: writing the magic close character 'V' followed by close(2)
//     stops the device ("disarm"). A holder that dies without the magic close
//     leaves the device running on most drivers (reboot race window).
//   - nowayout=1: nothing ever stops the countdown — 'V' is ignored and the
//     device keeps running after close(2). If nobody pets it, the node
//     reboots unconditionally. An armed nowayout device can only be survived
//     by petting it forever, and can only be cleared by a node reboot.
//
// Kernel references:
//
//   - Documentation/ABI/testing/sysfs-class-watchdog — the per-device
//     attributes exposed under /sys/class/watchdog/watchdogN. The "nowayout"
//     attribute (kernel >= 5.6) reports the effective per-device nowayout
//     state; "state" (kernel >= 4.9) reports "active"/"inactive"; "dev"
//     reports the major:minor device number; "identity" reports the driver
//     identity.
//   - Documentation/watchdog/watchdog-api.rst (Linux Watchdog Driver API) —
//     magic close 'V' and the nowayout module parameter semantics.
//   - Module parameters such as /sys/module/softdog/parameters/nowayout and
//     the watchdog core default /sys/module/watchdog/parameters/nowayout are
//     init-time defaults for devices registered afterwards; they are NOT the
//     effective state of an already-registered device (a driver may also
//     override them per device).
//
// # Authority rules (violating these invalidates results)
//
// The per-device sysfs attribute /sys/class/watchdog/watchdogN/nowayout is
// the ONLY source that decides the probe result. Module parameters, the
// watchdog-core default and the kernel command line are collected as
// diagnostics to help humans interpret a finding, but they never decide the
// outcome, and nowayout=false is never inferred from an absent parameter.
// A missing, unreadable or unparseable authoritative attribute yields
// NowayoutUnknown — its own, first-class state.
//
// Similarly, a disarm is only counted as successful when
// /sys/class/watchdog/watchdogN/state reads "inactive" after the magic close
// (see Prober.VerifyDisarmed). close(2) returning without error is never
// accepted as evidence: a nowayout device closes "successfully" and keeps
// running. "state" reading "active" after the close is the authoritative
// nowayout-hold detector.
//
// # Probe safety (RHWA-1068)
//
// Every probe in this package is strictly read-only access to sysfs, module
// parameter and /proc/cmdline paths. Nothing in this package ever opens a
// watchdog device node (e.g. /dev/watchdog), so probing can never disturb an
// existing holder of a device — including the other operator's agent on a
// shared device. Device opening happens only in the operators' own arming
// paths.
//
// All probes run against the device the caller is about to open; results are
// never cached by this package.
//
// # Linux-only
//
// The production paths in this package describe the Linux kernel watchdog
// subsystem and only make sense on Linux. The code compiles elsewhere but
// probes simply return the unknown states.
package watchdoginfo
