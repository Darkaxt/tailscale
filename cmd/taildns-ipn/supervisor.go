// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"errors"
	"fmt"
	"log"
	"time"
)

const (
	// trayUserQuitExitCode is the dedicated non-zero exit code returned by the
	// tray child only when the user explicitly chooses Quit from the tray menu.
	trayUserQuitExitCode = 42

	defaultRestartDelay = 3 * time.Second
	defaultResetAfter   = 5 * time.Minute
)

type childProcess interface {
	Wait() error
}

type exitCoder interface {
	ExitCode() int
}

type childStarter func() (childProcess, error)

type supervisorConfig struct {
	maxRestarts    int
	restartDelay   time.Duration
	resetAfter     time.Duration
	now            func() time.Time
	sleep          func(time.Duration)
	logf           func(format string, args ...any)
	isShuttingDown func() bool
}

func runSupervisor(start childStarter, maxRestarts int, isShuttingDown func() bool) error {
	return runSupervisorWithConfig(start, supervisorConfig{
		maxRestarts:    maxRestarts,
		restartDelay:   defaultRestartDelay,
		resetAfter:     defaultResetAfter,
		now:            time.Now,
		sleep:          time.Sleep,
		logf:           log.Printf,
		isShuttingDown: isShuttingDown,
	})
}

func runSupervisorWithConfig(start childStarter, cfg supervisorConfig) error {
	if cfg.now == nil {
		cfg.now = time.Now
	}
	if cfg.sleep == nil {
		cfg.sleep = time.Sleep
	}
	if cfg.logf == nil {
		cfg.logf = log.Printf
	}

	consecutiveRestarts := 0
	for {
		startedAt := cfg.now()
		child, err := start()
		if err != nil {
			return fmt.Errorf("starting TailDNS tray child: %w", err)
		}
		waitErr := child.Wait()
		uptime := cfg.now().Sub(startedAt)
		exitCode, hasCode := exitCodeFromError(waitErr)

		if hasCode && exitCode == trayUserQuitExitCode {
			cfg.logf("TailDNS tray child exited via Quit (exit_code=%d, uptime=%s); stopping supervisor", exitCode, uptime.Round(time.Millisecond))
			return nil
		}

		if cfg.resetAfter > 0 && uptime >= cfg.resetAfter {
			consecutiveRestarts = 0
		}
		consecutiveRestarts++
		if consecutiveRestarts > cfg.maxRestarts {
			cfg.logf("TailDNS tray child exited (exit_code=%d, err=%v, uptime=%s); giving up after %d consecutive restarts", exitCode, waitErr, uptime.Round(time.Millisecond), cfg.maxRestarts)
			if waitErr != nil {
				return fmt.Errorf("TailDNS tray child failed after %d restarts (exit_code=%d): %w", cfg.maxRestarts, exitCode, waitErr)
			}
			return fmt.Errorf("TailDNS tray child exited with code %d after %d restarts", exitCode, cfg.maxRestarts)
		}

		cfg.logf("TailDNS tray child exited (exit_code=%d, err=%v, uptime=%s); restarting in %s (%d/%d)", exitCode, waitErr, uptime.Round(time.Millisecond), cfg.restartDelay, consecutiveRestarts, cfg.maxRestarts)
		if cfg.restartDelay > 0 {
			cfg.sleep(cfg.restartDelay)
		}
		if cfg.isShuttingDown != nil && cfg.isShuttingDown() {
			cfg.logf("TailDNS tray supervisor holding restart while Windows session is shutting down")
			for cfg.isShuttingDown() {
				if cfg.restartDelay > 0 {
					cfg.sleep(cfg.restartDelay)
				}
			}
			cfg.logf("TailDNS tray supervisor resuming restart after Windows session shutdown cleared")
		}
	}
}

func childExitCode(quitRequested bool) int {
	if quitRequested {
		return trayUserQuitExitCode
	}
	return 0
}

func exitCodeFromError(err error) (int, bool) {
	if err == nil {
		return 0, true
	}
	var ec exitCoder
	if errors.As(err, &ec) {
		return ec.ExitCode(), true
	}
	return -1, false
}
