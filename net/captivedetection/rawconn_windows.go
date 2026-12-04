// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build windows

package captivedetection

import (
	"strings"
	"syscall"

	"tailscale.com/net/netns"
	"tailscale.com/types/logger"
)

// setSocketInterfaceIndex binds captive-portal probe sockets to ifIndex using
// upstream's netns helpers. TailDNS keeps the network argument so IPv6 probe
// sockets (including the fork's captive login probes) use IPV6_UNICAST_IF
// instead of upstream's IPv4-only binding.
func setSocketInterfaceIndex(c syscall.RawConn, ifIndex int, network string, _ logger.Logf) error {
	if ifIndex == 0 {
		return nil
	}
	if strings.HasSuffix(network, "6") {
		return netns.BindSocket6(c, uint32(ifIndex))
	}
	return netns.BindSocket4(c, uint32(ifIndex))
}
