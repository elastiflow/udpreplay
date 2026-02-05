//go:build linux

package gateway

import (
	"fmt"
	"net"

	"github.com/vishvananda/netlink"
)

// GetDefaultGateway returns the default gateway IP address for the system.
func GetDefaultGateway(ifaceName string) (net.IP, error) {
	routes, err := netlink.RouteList(nil, netlink.FAMILY_V4)
	if err != nil {
		return nil, fmt.Errorf("failed to list routes: %v", err)
	}

	var filterLinkIndex int
	if ifaceName != "" {
		link, err := netlink.LinkByName(ifaceName)
		if err != nil {
			return nil, fmt.Errorf("failed to get interface %s: %v", ifaceName, err)
		}
		filterLinkIndex = link.Attrs().Index
	}

	for _, rt := range routes {
		if rt.Dst != nil {
			continue
		}

		if rt.Gw == nil {
			continue
		}

		if ifaceName != "" && rt.LinkIndex != filterLinkIndex {
			continue
		}

		return rt.Gw, nil
	}

	return nil, fmt.Errorf("default gateway not found")
}
