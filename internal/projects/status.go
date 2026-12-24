package projects

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// LiveStatus represents the parsed runtime status of a project's main agent.
type LiveStatus struct {
	PID            int     `json:"pid"`
	State          string  `json:"state"`
	Summary        string  `json:"summary"`
	Turns          int     `json:"turns"`
	CtxPct         int     `json:"ctx_pct"`
	SessionID      string  `json:"session_id"`
	UpdatedAt      float64 `json:"updated_at"`
	Alive          bool    `json:"-"`
	EffectiveState string  `json:"-"`
	LastInputAt    float64 `json:"-"`
	HasLastInput   bool    `json:"-"`
}

// ReadAgentStatus reads and validates a project's live agent status file.
func ReadAgentStatus(project string) LiveStatus {
	raw, err := os.ReadFile(AgentStatusPath(project))
	if err != nil {
		return LiveStatus{}
	}
	var st LiveStatus
	if json.Unmarshal(raw, &st) != nil {
		return LiveStatus{}
	}
	if st.PID <= 0 || syscall.Kill(st.PID, 0) != nil {
		return LiveStatus{}
	}
	st.Alive = true
	st.EffectiveState = st.State
	if st.EffectiveState == "" {
		st.EffectiveState = "idle"
	}
	if st.EffectiveState == "done" || st.EffectiveState == "error" {
		if ackRaw, err := os.ReadFile(AgentAckPath(project)); err == nil {
			if ackTS, perr := strconv.ParseFloat(strings.TrimSpace(string(ackRaw)), 64); perr == nil && ackTS >= st.UpdatedAt {
				st.EffectiveState = "idle"
			}
		}
	}
	return st
}

// AckAgentStatus marks the project's agent done/error status as acknowledged.
func AckAgentStatus(project string) {
	p := AgentAckPath(project)
	_ = os.MkdirAll(filepath.Dir(p), 0700)
	ts := fmt.Sprintf("%.6f\n", float64(time.Now().UnixNano())/1e9)
	_ = os.WriteFile(p, []byte(ts), 0600)
}

// FormatShortAge formats a compact relative age ("12s", "5m", "2h", "3d").
func FormatShortAge(updatedAt float64) string {
	if updatedAt <= 0 {
		return ""
	}
	d := time.Since(time.Unix(int64(updatedAt), 0))
	if d < 0 {
		d = 0
	}
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	default:
		return fmt.Sprintf("%dd", int(d.Hours()/24))
	}
}

// FormatHumanAge formats a human-readable relative age ("just now", "5m ago", "2h 15m ago").
func FormatHumanAge(ts float64) string {
	if ts <= 0 {
		return ""
	}
	d := time.Since(time.Unix(int64(ts), 0))
	if d < 0 {
		d = 0
	}
	switch {
	case d < 5*time.Second:
		return "just now"
	case d < time.Minute:
		return fmt.Sprintf("%ds ago", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 24*time.Hour:
		h := int(d.Hours())
		m := int(d.Minutes()) % 60
		if h < 10 && m > 0 {
			return fmt.Sprintf("%dh %dm ago", h, m)
		}
		return fmt.Sprintf("%dh ago", h)
	case d < 30*24*time.Hour:
		return fmt.Sprintf("%dd ago", int(d.Hours()/24))
	case d < 365*24*time.Hour:
		return fmt.Sprintf("%dmo ago", int(d.Hours()/(24*30)))
	default:
		return fmt.Sprintf("%dy ago", int(d.Hours()/(24*365)))
	}
}

// StatusLastInputTS returns the most relevant recent-activity timestamp for sorting/display.
func StatusLastInputTS(st LiveStatus) float64 {
	if st.HasLastInput {
		return st.LastInputAt
	}
	if st.LastInputAt > 0 {
		return st.LastInputAt
	}
	if st.Alive && st.UpdatedAt > 0 {
		return st.UpdatedAt
	}
	return 0
}

// ReadCachedHumanActivity reads the cached tmux human-activity timestamp for project.
func ReadCachedHumanActivity(project string) float64 {
	raw, err := os.ReadFile(HumanActivityPath(project))
	if err != nil {
		return 0
	}
	v, err := strconv.ParseFloat(strings.TrimSpace(string(raw)), 64)
	if err != nil || v <= 0 {
		return 0
	}
	return v
}

// WriteCachedHumanActivity saves a cached tmux human-activity timestamp for project.
func WriteCachedHumanActivity(project string, ts float64) {
	if ts <= 0 {
		return
	}
	p := HumanActivityPath(project)
	_ = os.MkdirAll(filepath.Dir(p), 0700)
	_ = os.WriteFile(p, []byte(fmt.Sprintf("%d\n", int64(ts))), 0600)
}

// ParseTmuxHumanActivity parses "#{session_created}\t#{session_activity}\t#{session_last_attached}".
func ParseTmuxHumanActivity(raw string) float64 {
	parts := strings.Split(strings.TrimRight(raw, "\r\n"), "\t")
	if len(parts) < 3 {
		return 0
	}
	created, _ := strconv.ParseInt(strings.TrimSpace(parts[0]), 10, 64)
	activity, err := strconv.ParseInt(strings.TrimSpace(parts[1]), 10, 64)
	if err != nil || activity <= 0 {
		return 0
	}
	lastAttached := strings.TrimSpace(parts[2])
	if lastAttached == "" && activity <= created {
		return 0
	}
	return float64(activity)
}

// AgentStatePriority returns picker sort priority (0=done/err, 1=busy, 2=idle, 3=offline).
func AgentStatePriority(st LiveStatus) int {
	if !st.Alive {
		return 3
	}
	switch st.EffectiveState {
	case "error", "done":
		return 0
	case "busy":
		return 1
	default:
		return 2
	}
}

// SortForPick sorts project items in-place by agent status priority, recent activity, then name.
func SortForPick(items []Item, statuses map[string]LiveStatus) {
	sort.SliceStable(items, func(i, j int) bool {
		si := statuses[items[i].Name]
		sj := statuses[items[j].Name]
		pi := AgentStatePriority(si)
		pj := AgentStatePriority(sj)
		if pi != pj {
			return pi < pj
		}
		ti := StatusLastInputTS(si)
		tj := StatusLastInputTS(sj)
		if ti != tj {
			return ti > tj
		}
		return items[i].Name < items[j].Name
	})
}

// ClipOneLine collapses whitespace and truncates s to maxRunes runes with an ellipsis.
func ClipOneLine(s string, maxRunes int) string {
	s = strings.Join(strings.Fields(s), " ")
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	if maxRunes <= 1 {
		return "…"
	}
	return strings.TrimSpace(string(r[:maxRunes-1])) + "…"
}

// ShouldFocusAgentOnPick reports whether picking a project should focus its main agent pane.
func ShouldFocusAgentOnPick(st LiveStatus) bool {
	return st.Alive && (st.EffectiveState == "done" || st.EffectiveState == "error")
}

// FormatPickLine formats one row for the interactive project picker.
func FormatPickLine(it Item, st LiveStatus) string {
	age := FormatHumanAge(StatusLastInputTS(st))
	withAge := func(prefix string) string {
		if age != "" {
			return prefix + "  " + age
		}
		return prefix
	}
	if !st.Alive {
		return withAge("  " + it.Name)
	}
	switch st.EffectiveState {
	case "done":
		return withAge("● " + it.Name + "  DONE")
	case "error":
		return withAge("✖ " + it.Name + "  ERR")
	case "busy":
		return withAge("◐ " + it.Name + "  BUSY")
	default:
		return withAge("○ " + it.Name + "  IDLE")
	}
}
