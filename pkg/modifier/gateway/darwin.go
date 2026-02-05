//go:build darwin

package gateway

import (
	"fmt"
	"net"

	"golang.org/x/net/route"
)

var defaultRouteIPv4 = [4]byte{0, 0, 0, 0}

// GetDefaultGateway returns the default gateway IP address for the system.
func GetDefaultGateway(ifaceName string) (net.IP, error) {
	rib, err := route.FetchRIB(0, route.RIBTypeRoute, 0)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch routing table: %v", err)
	}

	messages, err := route.ParseRIB(route.RIBTypeRoute, rib)
	if err != nil {
		return nil, fmt.Errorf("failed to parse routing table: %v", err)
	}

	for _, msg := range messages {
		rm, ok := msg.(*route.RouteMessage)
		if !ok || len(rm.Addrs) < 2 {
			continue
		}

		dst, ok := rm.Addrs[0].(*route.Inet4Addr)
		if !ok || dst == nil || dst.IP != defaultRouteIPv4 {
			continue
		}

		gw, ok := rm.Addrs[1].(*route.Inet4Addr)
		if !ok || gw == nil {
			continue
		}

		return net.IPv4(gw.IP[0], gw.IP[1], gw.IP[2], gw.IP[3]), nil
	}

	return nil, fmt.Errorf("default gateway not found")
}
