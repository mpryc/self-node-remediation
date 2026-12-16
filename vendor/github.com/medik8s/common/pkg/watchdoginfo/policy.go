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

// NowayoutPolicy is the spec.watchdogNowayoutPolicy value: how agents arm a
// device whose nowayout state has been probed. The zero value means
// WarnAndArm, today's behavior (arm whatever is found, plus warnings).
type NowayoutPolicy string

const (
	// PolicyWarnAndArm arms regardless of the finding and warns loudly on
	// every channel when nowayout is true (or unknown). Zero-regression
	// default: absent = current behavior exactly.
	PolicyWarnAndArm NowayoutPolicy = "WarnAndArm"
	// PolicyRefuse refuses to arm a device that is nowayout (and —
	// conservatively — a device whose nowayout state is unknown). SNR
	// routes into its existing isSoftwareRebootEnabled fallback; SBR
	// becomes detection-only on that node. Detection and reporting stay
	// on in both.
	PolicyRefuse NowayoutPolicy = "Refuse"
	// PolicyAllowNowayout is the explicit, auditable opt-in to arm a
	// nowayout device (webhook warning on set). Arming such a device
	// means it can never be disarmed — a live-disarm request puts it in
	// nowayout-hold instead.
	PolicyAllowNowayout NowayoutPolicy = "AllowNowayout"
)

// String implements fmt.Stringer.
func (p NowayoutPolicy) String() string { return string(p) }

// Normalize returns the effective policy, defaulting an empty (absent) field
// to WarnAndArm. Unknown values also fall back to the default so a
// hand-edited CR can never widen the gate beyond today's behavior.
func (p NowayoutPolicy) Normalize() NowayoutPolicy {
	switch p {
	case PolicyRefuse, PolicyAllowNowayout:
		return p
	default:
		return PolicyWarnAndArm
	}
}

// AllowsArming reports whether a device with the given nowayout finding may
// be armed under this policy:
//
//	WarnAndArm / AllowNowayout: always
//	Refuse: only when nowayout is definitively false — true and unknown
//	        both refuse (unknown is treated conservatively as nowayout).
func (p NowayoutPolicy) AllowsArming(nowayout NowayoutValue) bool {
	switch p.Normalize() {
	case PolicyRefuse:
		return nowayout == NowayoutFalse
	default:
		return true
	}
}

// DisarmPolicy is the spec.watchdogDisarmPolicy value: whether in-flight
// remediation may hold a disarm request back. The zero value means Block,
// the safe default.
type DisarmPolicy string

const (
	// DisarmPolicyBlock is the default: the agent checks for non-terminal
	// remediation CRs targeting its node before the magic close and defers
	// while any exist.
	DisarmPolicyBlock DisarmPolicy = "Block"
	// DisarmPolicyAllowWithWarning overrides the gate for emergencies.
	DisarmPolicyAllowWithWarning DisarmPolicy = "AllowWithWarning"
)

// Normalize returns the effective disarm policy, defaulting an empty
// (absent) field to Block. Unknown values fall back to Block so a
// hand-edited CR can never silently bypass the gate.
func (p DisarmPolicy) Normalize() DisarmPolicy {
	if p == DisarmPolicyAllowWithWarning {
		return DisarmPolicyAllowWithWarning
	}
	return DisarmPolicyBlock
}

// Mode helps map a config CR's mode field; agents treat the zero value
// (absent) as ModeArmed — today's behavior.
func (m Mode) Normalize() Mode {
	if m == ModeDisarmed {
		return ModeDisarmed
	}
	return ModeArmed
}
