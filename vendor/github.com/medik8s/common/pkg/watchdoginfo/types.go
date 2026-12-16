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
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// NowayoutValue is the tri-state result of probing a watchdog device's
// effective nowayout setting. The zero value is not a valid state; probes
// always return one of the three constants below.
type NowayoutValue string

const (
	// NowayoutUnknown means the effective state could not be determined
	// (per-device sysfs attribute missing, unreadable or unparseable).
	// It is reported as its own state and, under a Refuse arming policy,
	// is treated conservatively as if nowayout were set.
	NowayoutUnknown NowayoutValue = "unknown"
	// NowayoutFalse means the per-device sysfs attribute reads "0": the
	// device can be stopped with a magic close.
	NowayoutFalse NowayoutValue = "false"
	// NowayoutTrue means the per-device sysfs attribute reads "1": the
	// device can never be stopped once started (only a node reboot clears
	// it). An armed nowayout device requires petting forever.
	NowayoutTrue NowayoutValue = "true"
)

// Mode is the desired watchdog mode as expressed on a remediator config CR
// (spec.watchdogMode). Absent means ModeArmed (current behavior).
type Mode string

const (
	// ModeArmed is the default: agents hold and pet their watchdog and
	// fencing is live.
	ModeArmed Mode = "Armed"
	// ModeDisarmed puts agents into maintenance mode: detection and
	// reporting stay on, all self-initiated fencing (watchdog stop-petting
	// and software reboot) is suppressed, and armed watchdogs are disarmed
	// with a magic close.
	ModeDisarmed Mode = "Disarmed"
)

// NodeState is the agent-reported per-node watchdog state, published in node
// annotations (values below are the annotation values) and mirrored into the
// config CR status rollup.
type NodeState string

const (
	// NodeStateArmed: the agent holds and pets the device; fencing is live.
	NodeStateArmed NodeState = "armed"
	// NodeStateDisarmed: watchdogMode=Disarmed was applied and the device
	// was verified stopped (sysfs state == "inactive"). The agent keeps
	// running; detection and reporting stay on.
	NodeStateDisarmed NodeState = "disarmed"
	// NodeStateNowayoutHold: an armed nowayout device that could not be
	// stopped. The agent pets it forever (an unplanned reboot would
	// otherwise fire) and self-fencing is suppressed. This is NOT a disarm
	// — the trigger stays live as long as the agent lives; plan a
	// controlled node reboot to clear it.
	NodeStateNowayoutHold NodeState = "nowayout-hold"
	// NodeStateUnarmedBlocked: nowayout was detected while the arming
	// policy was Refuse, so the agent deliberately did not arm the device.
	// The node runs without watchdog fencing by design (SNR falls back to
	// its software-reboot path; SBR is detection-only there).
	NodeStateUnarmedBlocked NodeState = "unarmed-blocked"
	// NodeStateUnknown: the watchdog state cannot be determined (device
	// discovery failed, open failed with EBUSY, or post-close
	// verification was unavailable). Never counts as disarmed.
	NodeStateUnknown NodeState = "unknown"
)

// DisarmVerification is the result of verifying a disarm by reading the
// device's sysfs state after a magic close. The zero value is the unknown
// result, the safe default.
type DisarmVerification uint8

const (
	// DisarmUnknown means the sysfs "state" attribute is missing or
	// unreadable (exotic or out-of-tree drivers). Never treated as a
	// successful disarm.
	DisarmUnknown DisarmVerification = iota
	// DisarmVerified means state == "inactive": positive, node-level
	// evidence that the device actually stopped.
	DisarmVerified
	// DisarmStillActive means state == "active": the device could not be
	// stopped — the authoritative nowayout-hold detector.
	DisarmStillActive
)

// String implements fmt.Stringer.
func (v DisarmVerification) String() string {
	switch v {
	case DisarmVerified:
		return "verified-disarmed"
	case DisarmStillActive:
		return "still-active"
	default:
		return "unknown"
	}
}

// Condition types written to the remediator config CRs' status. Each
// operator maintains only its own condition instances; the computation is
// shared because the strict completion semantics must be identical.
const (
	// ConditionTypeWatchdogsDisarmed is True only when every applicable
	// node reports a confirmed disarm for the current config generation,
	// within the freshness window. Anything else is an explicit non-True
	// outcome (PartialDisarm or AgentReportsStale). This is what the
	// pre-upgrade runbook waits on:
	// kubectl wait --for=condition=WatchdogsDisarmed=true <config>
	ConditionTypeWatchdogsDisarmed = "WatchdogsDisarmed"
	// ConditionTypeWatchdogsArmed is the symmetric post-re-arm gate:
	// True only when every applicable node reports armed for the current
	// generation.
	ConditionTypeWatchdogsArmed = "WatchdogsArmed"
	// ConditionTypeWatchdogDisarmBlocked names the nodes (and the
	// remediation CRs) that hold a disarm request back.
	ConditionTypeWatchdogDisarmBlocked = "WatchdogDisarmBlocked"
	// ConditionTypeWatchdogNowayoutDetected aggregates the per-node
	// nowayout findings. Unlike the mode conditions it is computed over
	// all reports regardless of freshness: a nowayout finding is durable
	// kernel state and must not disappear from the rollup when an agent
	// goes offline.
	ConditionTypeWatchdogNowayoutDetected = "WatchdogNowayoutDetected"
)

// Condition reasons for the conditions above.
const (
	ReasonAllNodesDisarmed   = "AllNodesDisarmed"
	ReasonPartialDisarm      = "PartialDisarm"
	ReasonAgentReportsStale  = "AgentReportsStale"
	ReasonAllNodesArmed      = "AllNodesArmed"
	ReasonPartialArm         = "PartialArm"
	ReasonNowayoutDetected   = "NowayoutDetected"
	ReasonNoNowayoutDetected = "NoNowayoutDetected"
	ReasonDisarmBlocked      = "DisarmBlocked"
	ReasonDisarmNotBlocked   = "DisarmNotBlocked"
)

// DefaultReportInterval is how often agents refresh their node annotations
// so the controller can distinguish fresh reports from stale ones.
const DefaultReportInterval = 5 * time.Minute

// DefaultFreshnessWindow is how old a report may be before the rollup
// stops trusting it (3x the default report interval).
const DefaultFreshnessWindow = 3 * DefaultReportInterval

// NodeReport is one agent's latest watchdog report for its node, as
// published in the agent-written node annotations.
type NodeReport struct {
	// NodeName is the name of the node the agent runs on.
	NodeName string
	// State is the agent-reported watchdog state.
	State NodeState
	// Nowayout is the per-device nowayout finding.
	Nowayout NowayoutValue
	// ObservedGeneration is the config CR metadata.generation the agent
	// acted on when it produced this report. Reports for an older
	// generation never confirm a newer request.
	ObservedGeneration int64
	// LastReportTime is when the agent last wrote the report.
	LastReportTime time.Time
	// DisarmBlockedBy names the non-terminal remediation CRs that hold a
	// disarm request back (empty when not blocked).
	DisarmBlockedBy []string
}

// NodeLists groups node names by reported state. Stale and Unknown are
// tracked separately from the detection-derived states so a strict rollup
// never mistakes missing data for success.
type NodeLists struct {
	Armed         []string `json:"armed,omitempty"`
	Disarmed      []string `json:"disarmed,omitempty"`
	NowayoutHold  []string `json:"nowayoutHold,omitempty"`
	ArmingBlocked []string `json:"armingBlocked,omitempty"`
	Unknown       []string `json:"unknown,omitempty"`
	Stale         []string `json:"stale,omitempty"`
}

// Rollup is the aggregated per-cluster watchdog status computed by the
// controllers from the agents' node reports.
type Rollup struct {
	// Nodes groups the node names by their current report state. Reports
	// that are stale or from an older generation land in Stale and are
	// excluded from the other lists.
	Nodes NodeLists `json:"nodes,omitempty"`
	// Disarmed is the strict WatchdogsDisarmed condition.
	Disarmed metav1.Condition `json:"disarmed,omitempty"`
	// Armed is the symmetric WatchdogsArmed condition.
	Armed metav1.Condition `json:"armed,omitempty"`
	// DisarmBlocked names nodes and remediation CRs holding a disarm.
	DisarmBlocked metav1.Condition `json:"disarmBlocked,omitempty"`
	// NowayoutDetected aggregates the durable per-node nowayout findings.
	NowayoutDetected metav1.Condition `json:"nowayoutDetected,omitempty"`
}

// String implements fmt.Stringer for convenient logging.
func (n NowayoutValue) String() string { return string(n) }

// String implements fmt.Stringer.
func (m Mode) String() string { return string(m) }

// String implements fmt.Stringer.
func (s NodeState) String() string { return string(s) }

// describeNodeList renders a node list for condition messages.
func describeNodeList(nodes []string) string {
	if len(nodes) == 0 {
		return "none"
	}
	out := ""
	for i, n := range nodes {
		if i > 0 {
			out += ", "
		}
		out += n
	}
	return out
}

// ensure the package documents its dependency on metav1 for condition types.
var _ = fmt.Sprintf
