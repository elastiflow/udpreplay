// Package arp provides ARP resolution functionality.
package arp

import (
	"fmt"
	"net"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcap"
)

const (
	ARPTimeout = 2 * time.Second
	ARPRetries = 3
)

// GetInterfaceNetwork returns the IP address and network (subnet) of the specified interface.
func GetInterfaceNetwork(ifaceName string) (*net.IPNet, net.IP, error) {
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to get interface %s: %v", ifaceName, err)
	}

	addrs, err := iface.Addrs()
	if err != nil {
		return nil, nil, fmt.Errorf("failed to get addresses for interface %s: %v", ifaceName, err)
	}

	// Find the first IPv4 address
	for _, addr := range addrs {
		ipNet, ok := addr.(*net.IPNet)
		if !ok {
			continue
		}

		ip4 := ipNet.IP.To4()
		if ip4 == nil {
			continue
		}

		return &net.IPNet{
			IP:   ip4,
			Mask: ipNet.Mask,
		}, ip4, nil
	}

	return nil, nil, fmt.Errorf("no IPv4 address found on interface %s", ifaceName)
}

// IsOnLocalSubnet checks if the given IP address is on the local subnet.
func IsOnLocalSubnet(ip net.IP, network *net.IPNet) bool {
	if ip == nil || network == nil {
		return false
	}
	return network.Contains(ip)
}

// ResolveMAC performs ARP resolution to find the MAC address for the given IP.
func ResolveMAC(handle *pcap.Handle, srcMAC net.HardwareAddr, srcIP, targetIP net.IP) (net.HardwareAddr, error) {
	srcIP4 := srcIP.To4()
	targetIP4 := targetIP.To4()
	if srcIP4 == nil || targetIP4 == nil {
		return nil, fmt.Errorf("ARP requires IPv4 addresses")
	}

	// Build ARP request packet
	eth := &layers.Ethernet{
		SrcMAC:       srcMAC,
		DstMAC:       net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, // Broadcast
		EthernetType: layers.EthernetTypeARP,
	}

	arp := &layers.ARP{
		AddrType:          layers.LinkTypeEthernet,
		Protocol:          layers.EthernetTypeIPv4,
		HwAddressSize:     6,
		ProtAddressSize:   4,
		Operation:         layers.ARPRequest,
		SourceHwAddress:   srcMAC,
		SourceProtAddress: srcIP4,
		DstHwAddress:      []byte{0, 0, 0, 0, 0, 0},
		DstProtAddress:    targetIP4,
	}

	// Serialize the packet
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{
		FixLengths:       true,
		ComputeChecksums: true,
	}

	if err := gopacket.SerializeLayers(buf, opts, eth, arp); err != nil {
		return nil, fmt.Errorf("failed to serialize ARP request: %v", err)
	}

	filter := fmt.Sprintf("arp and arp[6:2] = 2 and src host %s", targetIP4.String())
	if err := handle.SetBPFFilter(filter); err != nil {
		return nil, fmt.Errorf("failed to set BPF filter: %v", err)
	}

	for range ARPRetries {
		if err := handle.WritePacketData(buf.Bytes()); err != nil {
			return nil, fmt.Errorf("failed to send ARP request: %v", err)
		}

		mac, err := waitForARPReply(handle, targetIP4, ARPTimeout)
		if err == nil {
			handle.SetBPFFilter("")
			return mac, nil
		}

		if err != errARPTimeout {
			handle.SetBPFFilter("")
			return nil, err
		}
	}

	handle.SetBPFFilter("")
	return nil, fmt.Errorf("ARP resolution failed for %s after %d attempts", targetIP4, ARPRetries)
}

var errARPTimeout = fmt.Errorf("ARP timeout")

// waitForARPReply waits for an ARP reply from the target IP.
func waitForARPReply(handle *pcap.Handle, targetIP net.IP, timeout time.Duration) (net.HardwareAddr, error) {
	deadline := time.Now().Add(timeout)

	for time.Now().Before(deadline) {
		data, _, err := handle.ReadPacketData()
		if err != nil {
			if err == pcap.NextErrorTimeoutExpired {
				continue
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}

		packet := gopacket.NewPacket(data, handle.LinkType(), gopacket.NoCopy)

		arpLayer := packet.Layer(layers.LayerTypeARP)
		if arpLayer == nil {
			continue
		}

		arpReply, ok := arpLayer.(*layers.ARP)
		if !ok {
			continue
		}

		if arpReply.Operation != layers.ARPReply {
			continue
		}

		replyIP := net.IP(arpReply.SourceProtAddress)
		if replyIP.Equal(targetIP) {
			mac := make(net.HardwareAddr, 6)
			copy(mac, arpReply.SourceHwAddress)
			return mac, nil
		}
	}

	return nil, errARPTimeout
}
