// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

type fakeExitError struct {
	code int
}

func (e fakeExitError) Error() string { return fmt.Sprintf("exit status %d", e.code) }
func (e fakeExitError) ExitCode() int { return e.code }

type fakeChildStep struct {
	runFor time.Duration
	err    error
}

type fakeChild struct {
	onWait func() error
}

func (c fakeChild) Wait() error { return c.onWait() }

func TestSupervisor(t *testing.T) {
	tests := []struct {
		name         string
		steps        []fakeChildStep
		shuttingDown []bool
		wantStarts   int
		wantSleeps   int
		wantErr      bool
	}{
		{
			name: "quit_exit_code_stops_supervisor",
			steps: []fakeChildStep{
				{runFor: 10 * time.Second, err: fakeExitError{code: trayUserQuitExitCode}},
			},
			wantStarts: 1,
			wantSleeps: 0,
			wantErr:    false,
		},
		{
			name: "clean_exit_zero_restarts_then_quit_stops",
			steps: []fakeChildStep{
				{runFor: 10 * time.Second, err: nil},
				{runFor: 10 * time.Second, err: fakeExitError{code: trayUserQuitExitCode}},
			},
			wantStarts: 2,
			wantSleeps: 1,
			wantErr:    false,
		},
		{
			name: "crash_restarts_then_quit_stops",
			steps: []fakeChildStep{
				{runFor: 2 * time.Second, err: errors.New("crash")},
				{runFor: 2 * time.Second, err: fakeExitError{code: 1}},
				{runFor: 2 * time.Second, err: fakeExitError{code: trayUserQuitExitCode}},
			},
			wantStarts: 3,
			wantSleeps: 2,
			wantErr:    false,
		},
		{
			name: "crash_loop_hits_limit",
			steps: []fakeChildStep{
				{runFor: 2 * time.Second, err: errors.New("crash")},
				{runFor: 2 * time.Second, err: errors.New("crash")},
				{runFor: 2 * time.Second, err: errors.New("crash")},
				{runFor: 2 * time.Second, err: errors.New("crash")},
			},
			wantStarts: 4,
			wantSleeps: 3,
			wantErr:    true,
		},
		{
			name: "clean_exit_loop_hits_limit",
			steps: []fakeChildStep{
				{runFor: 2 * time.Second, err: nil},
				{runFor: 2 * time.Second, err: nil},
				{runFor: 2 * time.Second, err: nil},
				{runFor: 2 * time.Second, err: nil},
			},
			wantStarts: 4,
			wantSleeps: 3,
			wantErr:    true,
		},
		{
			name: "long_run_resets_restart_count",
			steps: []fakeChildStep{
				{runFor: 2 * time.Second, err: nil},
				{runFor: 2 * time.Second, err: nil},
				{runFor: 5 * time.Minute, err: nil},
				{runFor: 2 * time.Second, err: nil},
				{runFor: 2 * time.Second, err: nil},
				{runFor: 10 * time.Second, err: fakeExitError{code: trayUserQuitExitCode}},
			},
			wantStarts: 6,
			wantSleeps: 5,
			wantErr:    false,
		},
		{
			name: "held_while_shutting_down_then_restarts_after_cancel",
			steps: []fakeChildStep{
				{runFor: 2 * time.Second, err: nil},
				{runFor: 10 * time.Second, err: fakeExitError{code: trayUserQuitExitCode}},
			},
			// First true enters hold, next two keep holding, false exits hold.
			shuttingDown: []bool{true, true, true, false},
			wantStarts:   2,
			wantSleeps:   3,
			wantErr:      false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC)
			starts := 0
			shutdownChecks := 0
			var sleeps []time.Duration
			var logs []string

			err := runSupervisorWithConfig(func() (childProcess, error) {
				if starts >= len(tc.steps) {
					t.Fatalf("unexpected start #%d (only %d steps configured)", starts+1, len(tc.steps))
				}
				step := tc.steps[starts]
				starts++
				return fakeChild{
					onWait: func() error {
						now = now.Add(step.runFor)
						return step.err
					},
				}, nil
			}, supervisorConfig{
				maxRestarts:  3,
				restartDelay: 3 * time.Second,
				resetAfter:   5 * time.Minute,
				now:          func() time.Time { return now },
				sleep: func(d time.Duration) {
					sleeps = append(sleeps, d)
					now = now.Add(d)
				},
				logf: func(format string, args ...any) {
					logs = append(logs, fmt.Sprintf(format, args...))
				},
				isShuttingDown: func() bool {
					if shutdownChecks >= len(tc.shuttingDown) {
						return false
					}
					v := tc.shuttingDown[shutdownChecks]
					shutdownChecks++
					return v
				},
			})

			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr = %v", err, tc.wantErr)
			}
			if starts != tc.wantStarts {
				t.Fatalf("starts = %d, want %d", starts, tc.wantStarts)
			}
			if len(sleeps) != tc.wantSleeps {
				t.Fatalf("sleeps = %d, want %d", len(sleeps), tc.wantSleeps)
			}
			for i, d := range sleeps {
				if d != 3*time.Second {
					t.Fatalf("sleep[%d] = %s, want 3s", i, d)
				}
			}
			if len(tc.shuttingDown) > 0 {
				var holdStarts, holdEnds int
				for _, line := range logs {
					if strings.Contains(line, "holding restart while Windows session is shutting down") {
						holdStarts++
					}
					if strings.Contains(line, "resuming restart after Windows session shutdown cleared") {
						holdEnds++
					}
				}
				if holdStarts != 1 || holdEnds != 1 {
					t.Fatalf("shutdown hold logs: starts=%d ends=%d, want 1 and 1 (logs=%q)", holdStarts, holdEnds, logs)
				}
			}
		})
	}
}

func TestChildExitCode(t *testing.T) {
	if got := childExitCode(true); got != trayUserQuitExitCode {
		t.Fatalf("childExitCode(true) = %d, want %d", got, trayUserQuitExitCode)
	}
	if got := childExitCode(false); got != 0 {
		t.Fatalf("childExitCode(false) = %d, want 0", got)
	}
}
