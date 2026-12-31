//go:build linux

package agent

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/kaidstor/home-kai/internal/agent/wgdev"
	"github.com/kaidstor/home-kai/internal/api"
)

type stubDev struct {
	wgdev.Device
	name string
}

func (d stubDev) Name() string { return d.name }

type recordedIpt struct {
	iptCalls     [][]string
	restoreCalls []restoreCall
}

type restoreCall struct {
	args   []string
	script string
}

func stubIptablesRunners(t *testing.T, iptFn func(args ...string) ([]byte, error), restoreFn func(script string, args ...string) ([]byte, error)) *recordedIpt {
	t.Helper()
	origIpt := execIptables
	origRestore := execIptablesRestore
	t.Cleanup(func() {
		execIptables = origIpt
		execIptablesRestore = origRestore
	})

	rec := &recordedIpt{}
	execIptables = func(args ...string) ([]byte, error) {
		rec.iptCalls = append(rec.iptCalls, slices.Clone(args))
		if iptFn != nil {
			return iptFn(args...)
		}
		return nil, nil
	}
	execIptablesRestore = func(script string, args ...string) ([]byte, error) {
		rec.restoreCalls = append(rec.restoreCalls, restoreCall{
			args:   slices.Clone(args),
			script: script,
		})
		if restoreFn != nil {
			return restoreFn(script, args...)
		}
		return nil, nil
	}
	return rec
}

func TestApplyFilterHubAtomicRestoreAndHooks(t *testing.T) {
	installed := map[string]bool{}
	var events []string

	rec := stubIptablesRunners(t,
		func(args ...string) ([]byte, error) {
			events = append(events, "iptables "+strings.Join(args, " "))
			if len(args) >= 6 && args[2] == "-t" && args[3] == "filter" && args[4] == "-nL" && args[5] == "DOCKER-USER" {
				return nil, nil
			}
			if len(args) >= 6 && args[4] == "-C" {
				key := strings.Join(args[5:], " ")
				if installed[key] {
					return nil, nil
				}
				return []byte("No chain/target/match"), errors.New("exit status 1")
			}
			if len(args) >= 6 && args[4] == "-I" {
				installed[strings.Join(args[5:], " ")] = true
				return nil, nil
			}
			return nil, nil
		},
		func(script string, args ...string) ([]byte, error) {
			events = append(events, "iptables-restore "+strings.Join(args, " "))
			return nil, nil
		},
	)

	a := &Agent{
		st:  &State{Role: api.RoleHub, AdvertiseRoutes: []string{"10.1.0.0/24"}},
		dev: stubDev{name: "kai0"},
	}
	input := []api.FilterRule{{SrcCIDRs: []string{"100.87.0.0/16"}, Protocol: "udp", Ports: []string{"53"}}}
	forward := []api.ForwardRule{{SrcCIDRs: []string{"100.87.0.2/32"}, DstCIDRs: []string{"10.1.0.0/24"}, Protocol: "tcp", Ports: []string{"443"}}}

	if err := a.applyFilter(true, input, forward); err != nil {
		t.Fatalf("first applyFilter: %v", err)
	}
	if len(rec.restoreCalls) != 1 {
		t.Fatalf("want 1 iptables-restore call, got %d", len(rec.restoreCalls))
	}
	if !slices.Equal(rec.restoreCalls[0].args, []string{"--noflush", "--wait", "5"}) {
		t.Fatalf("unexpected restore args: %v", rec.restoreCalls[0].args)
	}
	script := rec.restoreCalls[0].script
	for _, want := range []string{":KAI-FILTER - [0:0]", ":KAI-FORWARD - [0:0]", "-F KAI-FILTER", "-F KAI-FORWARD"} {
		if !strings.Contains(script, want) {
			t.Fatalf("restore script missing %q:\n%s", want, script)
		}
	}

	restoreIdx := slices.Index(events, "iptables-restore --noflush --wait 5")
	if restoreIdx < 0 {
		t.Fatalf("missing restore event in %v", events)
	}
	for i, ev := range events {
		if strings.HasPrefix(ev, "iptables ") && !strings.HasPrefix(ev, "iptables --wait 5 ") {
			t.Fatalf("iptables call without --wait 5: %q", ev)
		}
		if strings.Contains(ev, " -I ") && i < restoreIdx {
			t.Fatalf("hook inserted before restore: %v", events)
		}
	}
	for _, wantHook := range []string{
		"INPUT -i kai0 -j KAI-FILTER",
		"DOCKER-USER -i kai0 -o kai0 -j KAI-FORWARD",
		"DOCKER-USER -i kai0 -d 10.1.0.0/24 -j KAI-FORWARD",
	} {
		if !installed[wantHook] {
			t.Fatalf("hook %q not installed; installed=%v", wantHook, installed)
		}
	}

	// Second apply when hooks already exist must not re-insert (-I).
	events = nil
	if err := a.applyFilter(true, input, forward); err != nil {
		t.Fatalf("second applyFilter: %v", err)
	}
	if len(rec.restoreCalls) != 2 {
		t.Fatalf("want 2 total restore calls, got %d", len(rec.restoreCalls))
	}
	for _, ev := range events {
		if strings.Contains(ev, " -I ") {
			t.Fatalf("unexpected hook insert when hooks already exist: %v", events)
		}
	}
}

func TestApplyFilterRestoreErrorDoesNotTouchHooks(t *testing.T) {
	rec := stubIptablesRunners(t,
		func(args ...string) ([]byte, error) {
			return nil, nil
		},
		func(script string, args ...string) ([]byte, error) {
			return []byte("iptables-restore: line 3 failed"), errors.New("exit status 2")
		},
	)

	a := &Agent{
		st:  &State{Role: api.RoleHub},
		dev: stubDev{name: "kai0"},
	}
	err := a.applyFilter(true, nil, nil)
	if err == nil {
		t.Fatal("expected error from failed iptables-restore")
	}
	for _, call := range rec.iptCalls {
		// Only the DOCKER-USER probe may run before restore; no mutating hook/chain ops.
		if slices.Contains(call, "-I") || slices.Contains(call, "-D") || slices.Contains(call, "-F") || slices.Contains(call, "-X") {
			t.Fatalf("mutating iptables call ran after restore failure: %v", call)
		}
	}

	// Malformed token must fail validation before invoking iptables-restore or hooks.
	rec.iptCalls = nil
	rec.restoreCalls = nil
	err = a.applyFilter(true, []api.FilterRule{{SrcCIDRs: []string{"10.0.0.1/32\n-A INPUT -j ACCEPT"}}}, nil)
	if err == nil {
		t.Fatal("expected error for injected newline in filter rule")
	}
	if len(rec.restoreCalls) != 0 {
		t.Fatalf("iptables-restore must not run on invalid token, got %d calls", len(rec.restoreCalls))
	}
	for _, call := range rec.iptCalls {
		if slices.Contains(call, "-I") || slices.Contains(call, "-D") || slices.Contains(call, "-F") || slices.Contains(call, "-X") {
			t.Fatalf("mutating iptables call ran after validation failure: %v", call)
		}
	}
}

func TestApplyFilterDisableDetachesHooksBeforeDeletingChains(t *testing.T) {
	var events []string
	rec := stubIptablesRunners(t,
		func(args ...string) ([]byte, error) {
			events = append(events, strings.Join(args, " "))
			if slices.Contains(args, "DOCKER-USER") {
				return nil, errors.New("No chain")
			}
			return nil, nil
		},
		nil,
	)

	a := &Agent{
		st:  &State{Role: api.RoleHub},
		dev: stubDev{name: "kai0"},
	}
	if err := a.applyFilter(false, nil, nil); err != nil {
		t.Fatalf("applyFilter(false): %v", err)
	}
	if len(rec.restoreCalls) != 0 {
		t.Fatalf("disable must not invoke iptables-restore, got %d", len(rec.restoreCalls))
	}

	wantOrder := []string{
		"--wait 5 -t filter -nL DOCKER-USER",
		"--wait 5 -t filter -C INPUT -i kai0 -j KAI-FILTER",
		"--wait 5 -t filter -D INPUT -i kai0 -j KAI-FILTER",
		"--wait 5 -t filter -C FORWARD -i kai0 -o kai0 -j KAI-FORWARD",
		"--wait 5 -t filter -D FORWARD -i kai0 -o kai0 -j KAI-FORWARD",
		"--wait 5 -t filter -F KAI-FILTER",
		"--wait 5 -t filter -X KAI-FILTER",
		"--wait 5 -t filter -F KAI-FORWARD",
		"--wait 5 -t filter -X KAI-FORWARD",
	}
	if !slices.Equal(events, wantOrder) {
		t.Fatalf("disable order:\n got %v\nwant %v", events, wantOrder)
	}
}

func TestApplyFilterSpokeSkipsForwardChain(t *testing.T) {
	rec := stubIptablesRunners(t, nil, nil)

	a := &Agent{
		st:  &State{Role: api.RoleNode},
		dev: stubDev{name: "kai0"},
	}
	if err := a.applyFilter(true, nil, nil); err != nil {
		t.Fatalf("spoke applyFilter: %v", err)
	}
	if len(rec.restoreCalls) != 1 {
		t.Fatalf("want 1 restore call, got %d", len(rec.restoreCalls))
	}
	if strings.Contains(rec.restoreCalls[0].script, "KAI-FORWARD") {
		t.Fatalf("plain spoke must not restore KAI-FORWARD:\n%s", rec.restoreCalls[0].script)
	}
	for _, call := range rec.iptCalls {
		if slices.Contains(call, "DOCKER-USER") || slices.Contains(call, "KAI-FORWARD") {
			t.Fatalf("plain spoke should not touch forward chains: %v", call)
		}
	}
}
