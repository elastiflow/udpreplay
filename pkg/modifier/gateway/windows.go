//go:build windows

package gateway

import (
	"encoding/binary"
	"fmt"
	"net"
	"syscall"
	"unsafe"
)

var (
	modiphlpapi           = syscall.NewLazyDLL("iphlpapi.dll")
	procGetIpForwardTable = modiphlpapi.NewProc("GetIpForwardTable")
)

// mibIPForwardRow represents a single row in the IP forwarding table. This corresponds to the Windows MIB_IPFORWARDROW structure.
type mibIPForwardRow struct {
	ForwardDest      uint32
	ForwardMask      uint32
	ForwardPolicy    uint32
	ForwardNextHop   uint32
	ForwardIfIndex   uint32
	ForwardType      uint32
	ForwardProto     uint32
	ForwardAge       uint32
	ForwardNextHopAS uint32
	ForwardMetric1   uint32
	ForwardMetric2   uint32
	ForwardMetric3   uint32
	ForwardMetric4   uint32
	ForwardMetric5   uint32
}

// GetDefaultGateway returns the default gateway IP address for the system.
func GetDefaultGateway(ifaceName string) (net.IP, error) {
	var filterIfIndex int
	if ifaceName != "" {
		iface, err := net.InterfaceByName(ifaceName)
		if err != nil {
			return nil, fmt.Errorf("failed to get interface %s: %v", ifaceName, err)
		}
		filterIfIndex = iface.Index
	}

	var size uint32
	ret, _, _ := procGetIpForwardTable.Call(
		0,
		uintptr(unsafe.Pointer(&size)),
		0,
	)

	if ret != 122 {
		return nil, fmt.Errorf("GetIpForwardTable failed to get size: error code %d", ret)
	}

	buf := make([]byte, size)

	ret, _, _ = procGetIpForwardTable.Call(
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
		0,
	)

	if ret != 0 {
		return nil, fmt.Errorf("GetIpForwardTable failed: error code %d", ret)
	}

	numEntries := *(*uint32)(unsafe.Pointer(&buf[0]))

	if numEntries == 0 {
		return nil, fmt.Errorf("no routes found in routing table")
	}

	const rowSize = unsafe.Sizeof(mibIPForwardRow{})
	rowsOffset := unsafe.Sizeof(uint32(0))

	for i := uint32(0); i < numEntries; i++ {
		offset := int(rowsOffset) + int(i)*int(rowSize)
		row := (*mibIPForwardRow)(unsafe.Pointer(&buf[offset]))

		if row.ForwardDest != 0 {
			continue
		}

		if row.ForwardNextHop == 0 {
			continue
		}

		if ifaceName != "" && int(row.ForwardIfIndex) != filterIfIndex {
			continue
		}

		ip := make(net.IP, 4)
		binary.LittleEndian.PutUint32(ip, row.ForwardNextHop)

		return ip, nil
	}

	return nil, fmt.Errorf("default gateway not found")
}
