// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build cgo || !darwin

package systray

import "testing"

func TestMarkQuitClickedSetsQuitRequestedAndReason(t *testing.T) {
	menu := &Menu{}
	if menu.QuitRequested() {
		t.Fatal("QuitRequested() = true on fresh Menu, want false")
	}
	menu.markQuitClicked()
	if !menu.QuitRequested() {
		t.Fatal("QuitRequested() = false after markQuitClicked, want true")
	}
	if got := menu.resolveExitReason(); got != "quit" {
		t.Fatalf("resolveExitReason() = %q, want %q", got, "quit")
	}
}

func TestDisplayVersion(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"1.107.0-taildns.92", "1.107.0.92"},
		{"1.108.0-taildns.1", "1.108.0.1"},
		{"1.107.0", "1.107.0"},
	}
	for _, tc := range tests {
		if got := displayVersion(tc.in); got != tc.want {
			t.Fatalf("displayVersion(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
