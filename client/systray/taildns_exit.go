// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build cgo || !darwin

package systray

import (
	"strings"

	"fyne.io/systray"
)

// displayVersion formats internal "<upstream>-taildns.<n>" versions as
// "<upstream>.<n>" for user-facing tray UI.
func displayVersion(long string) string {
	if base, seq, ok := strings.Cut(long, "-taildns."); ok && base != "" && seq != "" {
		return base + "." + seq
	}
	return long
}

// QuitRequested reports whether the menu exited because the user chose Quit.
func (menu *Menu) QuitRequested() bool {
	return menu.quitRequested.Load()
}

func (menu *Menu) setExitReason(reason string) {
	menu.exitReason.CompareAndSwap(nil, reason)
}

func (menu *Menu) markQuitClicked() {
	menu.quitRequested.Store(true)
	menu.setExitReason("quit")
}

func (menu *Menu) onQuitClicked() {
	menu.markQuitClicked()
	systray.Quit()
}

func (menu *Menu) resolveExitReason() string {
	reason, _ := menu.exitReason.Load().(string)
	if reason == "" && menu.ExternalExitReason != nil {
		reason = menu.ExternalExitReason()
	}
	if reason == "" {
		reason = "external"
	}
	return reason
}
