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
	"strconv"
	"strings"
	"time"

	"github.com/medik8s/common/pkg/watchdoginfo"

	corev1 "k8s.io/api/core/v1"
)

// ParseNodeReport extracts the agent-written watchdog report from a node's
// annotations. Nodes without the state annotation carry no report (no SNR
// agent, or a pre-upgrade agent): they are excluded from the rollup
// entirely - absence is never mistaken for stale data of an agent that
// exists, and a cluster without reports can never aggregate to success.
func ParseNodeReport(node *corev1.Node) (watchdoginfo.NodeReport, bool) {
	report := watchdoginfo.NodeReport{NodeName: node.Name}
	annotations := node.GetAnnotations()
	if annotations == nil {
		return report, false
	}

	state, ok := annotations[WatchdogStateAnnotation]
	if !ok {
		return report, false
	}
	report.State = watchdoginfo.NodeState(state)
	report.Nowayout = watchdoginfo.NowayoutValue(annotations[WatchdogNowayoutAnnotation])
	switch report.Nowayout {
	case watchdoginfo.NowayoutTrue, watchdoginfo.NowayoutFalse:
	default:
		// Absent or garbage values normalize to the unknown state -
		// never a hidden success.
		report.Nowayout = watchdoginfo.NowayoutUnknown
	}

	report.ObservedGeneration, _ = strconv.ParseInt(annotations[WatchdogObservedGenerationAnnotation], 10, 64)

	reportTime := annotations[WatchdogReportTimeAnnotation]
	if reportTime != "" {
		if parsed, err := time.Parse(time.RFC3339, reportTime); err == nil {
			report.LastReportTime = parsed
		}
	}

	if blockedBy := annotations[WatchdogDisarmBlockedByAnnotation]; blockedBy != "" {
		report.DisarmBlockedBy = strings.Split(blockedBy, ",")
	}

	return report, true
}

// HasWatchdogReportNodeAnnotation reports whether the node carries any
// agent-written watchdog annotation (used by the controller's watch
// predicate to only reconcile on relevant changes).
func HasWatchdogReportNodeAnnotation(node *corev1.Node) bool {
	if node == nil || node.Annotations == nil {
		return false
	}
	_, ok := node.Annotations[WatchdogStateAnnotation]
	return ok
}
