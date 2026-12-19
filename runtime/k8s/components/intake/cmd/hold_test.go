package main

import (
	"context"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/os-santiago/ai-sdlc/runtime/k8s/internal/intake"
)

// A hold is logged once, when it begins, with the fixed reason and issue
// numbers only; an unavailable lane check is logged too.
func TestHoldLinesNameNewHoldsOnly(t *testing.T) {
	lines := holdLines(intake.ScanResult{Holds: []intake.Hold{{Issue: 65, Blocker: 64, Fresh: true}, {Issue: 66, Blocker: 64}}, LaneCheckUnavailable: 1})
	want := []string{
		"intake held issue #65: repository-busy (lane of issue #64 is not terminal)",
		"warning: intake repository lane check unavailable, deferred 1 issue transitions",
	}
	if !slices.Equal(lines, want) {
		t.Fatalf("hold lines %q", lines)
	}
	if lines := holdLines(intake.ScanResult{HoldReleaseFailed: true}); !slices.Equal(lines, []string{"warning: intake could not release repository lane holds it no longer renews; the next complete scan retries"}) {
		t.Fatalf("release failure lines %q", lines)
	}
	if lines := holdLines(intake.ScanResult{Holds: []intake.Hold{{Issue: 66, Blocker: 64}}}); len(lines) != 0 {
		t.Fatalf("renewed hold logged again %q", lines)
	}
}

func TestConcurrentLanesIsOffByDefault(t *testing.T) {
	t.Setenv("AI_SDLC_INTAKE_CONCURRENT_LANES", "")
	if concurrentLanes() {
		t.Fatal("one lane per repository is off by default")
	}
	t.Setenv("AI_SDLC_INTAKE_CONCURRENT_LANES", "true")
	if !concurrentLanes() {
		t.Fatal("the opt-out was ignored")
	}
}

// A held issue recorded for admission only, and a hold admission's refusal
// released, are each logged once with the issue number only (issue #1355).
func TestHoldLinesNameAdmissionOnlyAndRefusedIssues(t *testing.T) {
	lines := holdLines(intake.ScanResult{Holds: []intake.Hold{{Issue: 93, Blocker: 92, Reason: "repository-busy", Fresh: true}}, Queued: []int{93}, Refused: []int{94}})
	want := []string{
		"intake held issue #93: repository-busy (lane of issue #92 is not terminal)",
		"intake recorded held issue #93 for admission only; it is dispatched once the hold ends and admission accepted it",
		"intake released issue #94: admission refused it, so it does not wait for the lane",
	}
	if !slices.Equal(lines, want) {
		t.Fatalf("hold lines %q", lines)
	}
}

func TestLaneLimitRefusedBeforeBootstrap(t *testing.T) {
	if os.Getenv("LANE_LIMIT_CHILD") == "yes" {
		os.Args = os.Args[:1]
		main()
		return
	}
	for _, n := range []string{"2", "0", "-1", "01", "bad"} {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestLaneLimitRefusedBeforeBootstrap$")
		cmd.Env = append(os.Environ(), "LANE_LIMIT_CHILD=yes", "AI_SDLC_INTAKE_LANE_LIMIT="+n)
		out, err := cmd.CombinedOutput()
		cancel()
		if err == nil || !strings.HasSuffix(string(out), "AI_SDLC_INTAKE_LANE_LIMIT must be 1 until serialized publication is available\n") || strings.Count(string(out), "\n") != 1 {
			t.Fatalf("limit %q got %v %q", n, err, out)
		}
	}
}
