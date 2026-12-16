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
	"sort"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Aggregate computes the per-cluster watchdog status rollup from the agents'
// node reports. It is pure logic, shared by the SNR and SBR controllers so
// the strict completion semantics are identical everywhere.
//
// # Strict completion semantics (no false success)
//
// A report is current iff its ObservedGeneration equals the given
// generation AND it is not older than the freshness window. Reports that are
// stale or from an older generation land in Nodes.Stale and never confirm
// anything: stale annotations from a previous disarm can never be mistaken
// for confirmation of the current one.
//
// WatchdogsDisarmed=True (Reason=AllNodesDisarmed) requires positive
// evidence: at least one report, every report current, and every report
// disarmed. Nodes in nowayout-hold or armed block it (PartialDisarm); nodes
// whose state is unknown block it; any stale report blocks it
// (AgentReportsStale). Nodes that are unarmed-blocked (nowayout detected
// under a Refuse policy, so the agent never armed the device) do NOT block
// it: no watchdog is running on those nodes, so nothing needs disarming.
//
// WatchdogsArmed is symmetric: True (Reason=AllNodesArmed) only when every
// current report is armed. Unarmed-blocked nodes DO block it — reporting
// "fencing restored" while a node is deliberately unarmed would be a false
// success for the Refuse policy posture.
//
// Both conditions are computed purely from node truth, independent of the
// desired mode, so they can never contradict the per-node reports.
//
// WatchdogNowayoutDetected is computed over ALL reports (fresh or stale):
// the nowayout finding is durable kernel state, and hiding it because an
// agent went offline would be exactly the kind of silent regression this
// design forbids.
//
// WatchdogDisarmBlocked names the nodes (and the remediation CRs) whose
// disarm request is held back by in-flight remediation. Gating itself is
// agent-side (before the magic close); the controller only aggregates.
func Aggregate(desired Mode, generation int64, reports []NodeReport, now time.Time, freshness time.Duration) Rollup {
	rollup := Rollup{
		Nodes: NodeLists{},
	}

	if freshness <= 0 {
		freshness = DefaultFreshnessWindow
	}

	nowayoutNodes := []string{}
	blockedNodes := map[string][]string{}
	staleReports := []NodeReport{}

	for _, report := range reports {
		if report.ObservedGeneration != generation || report.LastReportTime.IsZero() ||
			now.Sub(report.LastReportTime) > freshness {
			rollup.Nodes.Stale = append(rollup.Nodes.Stale, report.NodeName)
			staleReports = append(staleReports, report)
		} else {
			switch report.State {
			case NodeStateArmed:
				rollup.Nodes.Armed = append(rollup.Nodes.Armed, report.NodeName)
			case NodeStateDisarmed:
				rollup.Nodes.Disarmed = append(rollup.Nodes.Disarmed, report.NodeName)
			case NodeStateNowayoutHold:
				rollup.Nodes.NowayoutHold = append(rollup.Nodes.NowayoutHold, report.NodeName)
			case NodeStateUnarmedBlocked:
				rollup.Nodes.ArmingBlocked = append(rollup.Nodes.ArmingBlocked, report.NodeName)
			default:
				rollup.Nodes.Unknown = append(rollup.Nodes.Unknown, report.NodeName)
			}
			if len(report.DisarmBlockedBy) > 0 {
				blockedNodes[report.NodeName] = report.DisarmBlockedBy
			}
		}

		// The nowayout finding is durable: collect it from all reports,
		// stale included.
		if report.Nowayout == NowayoutTrue || report.State == NodeStateNowayoutHold {
			nowayoutNodes = append(nowayoutNodes, report.NodeName)
		}
	}

	sortLists(rollup.Nodes)
	sortStrings(nowayoutNodes)

	rollup.Disarmed = aggregateDisarmed(desired, generation, rollup.Nodes, len(reports), now)
	rollup.Armed = aggregateArmed(desired, generation, rollup.Nodes, len(reports), now)
	rollup.DisarmBlocked = aggregateDisarmBlocked(generation, blockedNodes, now)
	rollup.NowayoutDetected = aggregateNowayout(generation, nowayoutNodes, len(reports), now)
	return rollup
}

// aggregateDisarmed computes the strict WatchdogsDisarmed condition.
func aggregateDisarmed(desired Mode, generation int64, nodes NodeLists, totalReports int, now time.Time) metav1.Condition {
	cond := metav1.Condition{
		Type:               ConditionTypeWatchdogsDisarmed,
		ObservedGeneration: generation,
		LastTransitionTime: metav1.NewTime(now),
	}

	// Definitive blockers first: these nodes hold a running watchdog that
	// was not disarmed, and each has a concrete admin action.
	if len(nodes.Armed) > 0 || len(nodes.NowayoutHold) > 0 {
		cond.Status = metav1.ConditionFalse
		cond.Reason = ReasonPartialDisarm
		cond.Message = partialDisarmMessage(desired, nodes)
		return cond
	}

	// Missing data: reports that are stale or from an older generation
	// (and a cluster with no reports at all) can never confirm a disarm.
	if len(nodes.Stale) > 0 || totalReports == 0 {
		cond.Status = metav1.ConditionFalse
		cond.Reason = ReasonAgentReportsStale
		cond.Message = staleMessage(nodes)
		return cond
	}

	// Fresh-but-unknown states (device held elsewhere, verification
	// unavailable) are explicit non-success.
	if len(nodes.Unknown) > 0 {
		cond.Status = metav1.ConditionFalse
		cond.Reason = ReasonPartialDisarm
		cond.Message = fmt.Sprintf(
			"watchdog state unknown on node(s): %s; treat fencing state as unknown for those nodes",
			describeNodeList(nodes.Unknown))
		return cond
	}

	// Every current report is disarmed or unarmed-by-design. Unarmed-
	// blocked nodes have no running watchdog (the agent refused to arm
	// it), so they do not block the disarm condition — but they are
	// called out so the operator cannot miss them.
	cond.Status = metav1.ConditionTrue
	cond.Reason = ReasonAllNodesDisarmed
	cond.Message = fmt.Sprintf("all %d reporting nodes confirmed disarmed for generation %d",
		len(nodes.Disarmed)+len(nodes.ArmingBlocked), generation)
	if len(nodes.ArmingBlocked) > 0 {
		cond.Message += fmt.Sprintf(
			"; node(s) %s run unarmed by design (nowayout + Refuse policy; no watchdog armed, nothing to disarm)",
			describeNodeList(nodes.ArmingBlocked))
	}
	return cond
}

// aggregateArmed computes the symmetric WatchdogsArmed condition.
func aggregateArmed(desired Mode, generation int64, nodes NodeLists, totalReports int, now time.Time) metav1.Condition {
	cond := metav1.Condition{
		Type:               ConditionTypeWatchdogsArmed,
		ObservedGeneration: generation,
		LastTransitionTime: metav1.NewTime(now),
	}

	if len(nodes.Disarmed) > 0 || len(nodes.NowayoutHold) > 0 || len(nodes.ArmingBlocked) > 0 {
		cond.Status = metav1.ConditionFalse
		cond.Reason = ReasonPartialArm
		cond.Message = partialArmMessage(desired, nodes)
		return cond
	}

	if len(nodes.Stale) > 0 || totalReports == 0 {
		cond.Status = metav1.ConditionFalse
		cond.Reason = ReasonAgentReportsStale
		cond.Message = staleMessage(nodes)
		return cond
	}

	if len(nodes.Unknown) > 0 {
		cond.Status = metav1.ConditionFalse
		cond.Reason = ReasonPartialArm
		cond.Message = fmt.Sprintf(
			"watchdog state unknown on node(s): %s; treat fencing state as unknown for those nodes",
			describeNodeList(nodes.Unknown))
		return cond
	}

	cond.Status = metav1.ConditionTrue
	cond.Reason = ReasonAllNodesArmed
	cond.Message = fmt.Sprintf("all %d reporting nodes confirmed armed for generation %d",
		len(nodes.Armed), generation)
	return cond
}

// aggregateDisarmBlocked computes the WatchdogDisarmBlocked condition from
// the agents' in-flight gating reports. Gating itself is agent-side; the
// controller only aggregates and names the blockers.
func aggregateDisarmBlocked(generation int64, blockedNodes map[string][]string, now time.Time) metav1.Condition {
	cond := metav1.Condition{
		Type:               ConditionTypeWatchdogDisarmBlocked,
		ObservedGeneration: generation,
		LastTransitionTime: metav1.NewTime(now),
	}

	if len(blockedNodes) == 0 {
		cond.Status = metav1.ConditionFalse
		cond.Reason = ReasonDisarmNotBlocked
		cond.Message = "no disarm request is held back by in-flight remediation"
		return cond
	}

	cond.Status = metav1.ConditionTrue
	cond.Reason = ReasonDisarmBlocked
	message := "disarm deferred by in-flight remediation: "
	first := true
	// Deterministic order for stable messages.
	names := make([]string, 0, len(blockedNodes))
	for name := range blockedNodes {
		names = append(names, name)
	}
	sortStrings(names)
	for _, name := range names {
		if !first {
			message += "; "
		}
		first = false
		message += fmt.Sprintf("node %s: %s", name, describeNodeList(blockedNodes[name]))
	}
	message += ". Remediation CRs are not executed in watchdog maintenance mode; they resume when re-armed"
	cond.Message = message
	return cond
}

// aggregateNowayout computes the WatchdogNowayoutDetected condition over all
// reports (fresh or stale): the finding is durable kernel state.
func aggregateNowayout(generation int64, nowayoutNodes []string, totalReports int, now time.Time) metav1.Condition {
	cond := metav1.Condition{
		Type:               ConditionTypeWatchdogNowayoutDetected,
		ObservedGeneration: generation,
		LastTransitionTime: metav1.NewTime(now),
	}

	if len(nowayoutNodes) == 0 {
		cond.Status = metav1.ConditionFalse
		cond.Reason = ReasonNoNowayoutDetected
		if totalReports == 0 {
			cond.Message = "no agent reports yet"
		} else {
			cond.Message = "no nowayout watchdog detected on any reporting node"
		}
		return cond
	}

	cond.Status = metav1.ConditionTrue
	cond.Reason = ReasonNowayoutDetected
	cond.Message = fmt.Sprintf(
		"nowayout watchdog detected on node(s): %s; an armed nowayout device can never be stopped - "+
			"disarm requests put it in nowayout-hold (petting forever, fencing suppressed), "+
			"and only a controlled node reboot clears it",
		describeNodeList(nowayoutNodes))
	return cond
}

func partialDisarmMessage(desired Mode, nodes NodeLists) string {
	message := ""
	if len(nodes.NowayoutHold) > 0 {
		message += fmt.Sprintf(
			"nowayout-hold on node(s): %s - the watchdog could not be stopped, the agent pets it forever and fencing is suppressed; "+
				"plan a controlled node reboot as part of this maintenance window",
			describeNodeList(nodes.NowayoutHold))
	}
	if len(nodes.Armed) > 0 {
		if message != "" {
			message += "; "
		}
		message += fmt.Sprintf("still armed on node(s): %s - disarm did not complete on those nodes",
			describeNodeList(nodes.Armed))
	}
	if len(nodes.Stale) > 0 {
		if message != "" {
			message += "; "
		}
		message += fmt.Sprintf(
			"agent reports stale or missing on node(s): %s - treat the fencing state as unknown for those nodes",
			describeNodeList(nodes.Stale))
	}
	if desired == ModeDisarmed {
		message += ". Wait for those nodes to complete or investigate; do not start the upgrade while this condition is False"
	}
	return message
}

func partialArmMessage(desired Mode, nodes NodeLists) string {
	message := ""
	if len(nodes.Disarmed) > 0 {
		message += fmt.Sprintf("disarmed on node(s): %s", describeNodeList(nodes.Disarmed))
	}
	if len(nodes.NowayoutHold) > 0 {
		if message != "" {
			message += "; "
		}
		message += fmt.Sprintf(
			"nowayout-hold on node(s): %s - fencing is suppressed while the agent pets the watchdog; "+
				"re-arming restores the trigger, only a node reboot clears the hold state",
			describeNodeList(nodes.NowayoutHold))
	}
	if len(nodes.ArmingBlocked) > 0 {
		if message != "" {
			message += "; "
		}
		message += fmt.Sprintf(
			"unarmed by design on node(s): %s (nowayout + Refuse policy)",
			describeNodeList(nodes.ArmingBlocked))
	}
	if desired == ModeArmed {
		message += ". Fencing is not fully restored; do not consider the re-arm complete while this condition is False"
	}
	return message
}

func staleMessage(nodes NodeLists) string {
	if len(nodes.Stale) > 0 {
		return fmt.Sprintf(
			"agent reports for the current generation are stale or missing on node(s): %s; "+
				"treat the fencing state as unknown for those nodes",
			describeNodeList(nodes.Stale))
	}
	return "no agent reports yet; treat the fencing state as unknown"
}

// sortLists sorts every node list for stable, diffable status output.
func sortLists(nodes NodeLists) {
	sortStrings(nodes.Armed)
	sortStrings(nodes.Disarmed)
	sortStrings(nodes.NowayoutHold)
	sortStrings(nodes.ArmingBlocked)
	sortStrings(nodes.Unknown)
	sortStrings(nodes.Stale)
}

func sortStrings(s []string) {
	sort.Strings(s)
}
