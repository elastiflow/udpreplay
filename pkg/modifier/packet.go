package modifier

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/elastiflow/udpreplay/pkg/modifier/arp"
	"github.com/elastiflow/udpreplay/pkg/modifier/gateway"
	"github.com/elastiflow/udpreplay/pkg/reader"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcap"
)

// ModifiedPacket represents a modified packet ready to send.
type ModifiedPacket struct {
	Packet []byte        // serialized modified packet
	Delta  time.Duration // delay from previous packet
	Last   bool          // end-of-PCAP indicator
}

// Config holds the configuration for the packet modifier.
type Config struct {
	InterfaceName   string
	DestIP          net.IP  // nil means use original from PCAP
	DestPort        uint16  // 0 means use original from PCAP
	TimeMode        float64 // -1 = fast as possible, 0 = PCAP timing, >0 = fixed delay
	SpeedMultiplier float64 // only used when TimeMode == 0
	Verbose         bool
}

// Modifier modifies packets before transmission.
type Modifier struct {
	config        Config
	srcMAC        net.HardwareAddr
	srcIP         net.IP
	dstMAC        net.HardwareAddr
	isLoopback    bool
	prevTimestamp time.Time
	handle        *pcap.Handle
}

// New creates a new packet modifier.
func New(config Config) (*Modifier, error) {
	m := &Modifier{
		config: config,
	}

	// Get interface
	iface, err := net.InterfaceByName(config.InterfaceName)
	if err != nil {
		return nil, fmt.Errorf("failed to get interface %s: %v", config.InterfaceName, err)
	}

	m.srcMAC = iface.HardwareAddr
	if config.Verbose {
		fmt.Printf("Modifier: Interface %s MAC: %s\n", config.InterfaceName, m.srcMAC)
	}

	// Check if loopback interface
	m.isLoopback = isLoopbackInterface(config.InterfaceName)
	if m.isLoopback {
		if config.Verbose {
			fmt.Printf("Modifier: Detected loopback writer interface %s, skipping ARP resolution\n", config.InterfaceName)
		}
		// For loopback, use the same MAC for src and dst (or zeros)
		m.dstMAC = m.srcMAC
		return m, nil
	}

	// Only do ARP resolution if we have a destination IP override
	if config.DestIP != nil {
		if config.Verbose {
			fmt.Printf("Modifier: Destination override specified: %s\n", config.DestIP)
		}

		// Get interface IP address and network for ARP resolution
		network, srcIP, err := arp.GetInterfaceNetwork(config.InterfaceName)
		if err != nil {
			return nil, fmt.Errorf("failed to get interface network: %v", err)
		}
		m.srcIP = srcIP
		if config.Verbose {
			fmt.Printf("Modifier: Interface %s IP: %s/%d\n", config.InterfaceName, srcIP, network.Mask)
		}

		// Open pcap handle for ARP
		handle, err := pcap.OpenLive(config.InterfaceName, 65536, true, pcap.BlockForever)
		if err != nil {
			return nil, fmt.Errorf("failed to open interface for ARP: %v", err)
		}
		m.handle = handle

		if config.Verbose {
			fmt.Printf("Modifier: Opened interface for ARP resolution\n")
		}

		// Determine target IP for ARP
		targetIP := config.DestIP

		// Check if destination is on local subnet
		if !arp.IsOnLocalSubnet(config.DestIP, network) {
			// Need to ARP for gateway
			if config.Verbose {
				fmt.Printf("Modifier: Destination %s is off-subnet, looking up gateway\n", config.DestIP)
			}
			gwIP, err := gateway.GetDefaultGateway(config.InterfaceName)
			if err != nil {
				handle.Close()
				return nil, fmt.Errorf("destination is off-subnet and failed to get gateway: %v", err)
			}
			if config.Verbose {
				fmt.Printf("Modifier: Using gateway %s for ARP\n", gwIP)
			}
			targetIP = gwIP
		}

		// Perform ARP resolution
		if config.Verbose {
			fmt.Printf("Modifier: Resolving MAC for %s...\n", targetIP)
		}
		dstMAC, err := arp.ResolveMAC(handle, m.srcMAC, m.srcIP, targetIP)
		if err != nil {
			handle.Close()
			return nil, fmt.Errorf("ARP resolution failed: %v", err)
		}
		m.dstMAC = dstMAC
		if config.Verbose {
			fmt.Printf("Modifier: Resolved MAC: %s\n", dstMAC)
		}
	} else {
		if config.Verbose {
			fmt.Printf("Modifier: No destination override, will use MAC addresses from PCAP\n")
		}
	}

	return m, nil
}

// Run processes packets from the input channel and sends modified packets to the output channel.
func (m *Modifier) Run(ctx context.Context, in <-chan reader.RawPacket, out chan<- ModifiedPacket) error {
	defer close(out)
	defer func() {
		if m.handle != nil {
			m.handle.Close()
		}
	}()

	if m.config.Verbose {
		fmt.Printf("Modifier: Starting packet modification\n")
	}

	firstPacket := true
	packetsProcessed := 0

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case rawPacket, ok := <-in:
			if !ok {
				// Channel closed
				if m.config.Verbose {
					fmt.Printf("Modifier: Input channel closed, processed %d packets\n", packetsProcessed)
				}
				return nil
			}
			packetsProcessed++

			if m.config.Verbose && rawPacket.Last {
				fmt.Printf("Modifier: Received packet with Last=true (packet #%d)\n", packetsProcessed)
			}

			// Parse packet (reader BPF filters for UDP, so all packets should be UDP)
			packet := gopacket.NewPacket(rawPacket.Data, layers.LayerTypeEthernet, gopacket.NoCopy)

			// Extract layers
			ethLayer := packet.Layer(layers.LayerTypeEthernet)
			ipLayer := packet.Layer(layers.LayerTypeIPv4)
			udpLayer := packet.Layer(layers.LayerTypeUDP)

			if ethLayer == nil || ipLayer == nil || udpLayer == nil {
				// Should not happen due to BPF filter, but skip if it does
				if m.config.Verbose {
					fmt.Printf("Modifier: WARNING - Received non-UDP packet (should not happen with BPF filter)\n")
				}
				continue
			}

			eth, _ := ethLayer.(*layers.Ethernet)
			ip, _ := ipLayer.(*layers.IPv4)
			udp, _ := udpLayer.(*layers.UDP)

			// Calculate time delta
			var delta time.Duration
			if m.config.TimeMode == -1 {
				// Fast as possible
				delta = 0
			} else if m.config.TimeMode == 0 {
				// Use PCAP timing
				if firstPacket {
					delta = 0
				} else {
					realDelta := rawPacket.Timestamp.Sub(m.prevTimestamp)
					delta = time.Duration(float64(realDelta) / m.config.SpeedMultiplier)
				}
			} else {
				// Fixed delay
				delta = time.Duration(m.config.TimeMode * float64(time.Second))
			}

			m.prevTimestamp = rawPacket.Timestamp
			firstPacket = false

			// Modify packet
			newEth := &layers.Ethernet{
				SrcMAC:       m.srcMAC,
				DstMAC:       m.dstMAC,
				EthernetType: layers.EthernetTypeIPv4,
			}

			// If we don't have a destination MAC (no override specified), use original
			if m.config.DestIP == nil {
				newEth.DstMAC = eth.DstMAC
			}

			newIP := &layers.IPv4{
				Version:    4,
				IHL:        5,
				TOS:        ip.TOS,
				Length:     ip.Length,
				Id:         ip.Id,
				Flags:      ip.Flags,
				FragOffset: ip.FragOffset,
				TTL:        64, // Reset TTL
				Protocol:   layers.IPProtocolUDP,
				SrcIP:      ip.SrcIP,
				DstIP:      ip.DstIP,
			}

			// Override destination IP if specified
			if m.config.DestIP != nil {
				newIP.DstIP = m.config.DestIP
			}

			newUDP := &layers.UDP{
				SrcPort: udp.SrcPort,
				DstPort: udp.DstPort,
			}

			// Override destination port if specified
			if m.config.DestPort != 0 {
				newUDP.DstPort = layers.UDPPort(m.config.DestPort)
			}

			// Set network layer for checksum calculation
			if err := newUDP.SetNetworkLayerForChecksum(newIP); err != nil {
				return fmt.Errorf("failed to set network layer for checksum: %v", err)
			}

			// Serialize packet
			buf := gopacket.NewSerializeBuffer()
			opts := gopacket.SerializeOptions{
				FixLengths:       true,
				ComputeChecksums: true,
			}

			// Get UDP payload
			payload := udp.Payload

			// For loopback interfaces, serialize with proper loopback header
			var serializeErr error
			if m.isLoopback {
				// Loopback on macOS/BSD uses DLT_NULL: 4-byte protocol family header + IP packet
				// Protocol family: AF_INET (2) for IPv4, little-endian uint32
				if m.config.Verbose && packetsProcessed == 1 {
					fmt.Printf("Modifier: Using loopback mode (DLT_NULL format)\n")
				}

				// Create loopback header (4 bytes, AF_INET = 2 for IPv4)
				loopbackHeader := []byte{0x02, 0x00, 0x00, 0x00} // AF_INET in little-endian

				// Serialize IP + UDP + payload
				serializeErr = gopacket.SerializeLayers(buf, opts, newIP, newUDP, gopacket.Payload(payload))
				if serializeErr == nil {
					// Prepend loopback header to the serialized packet
					ipPacket := buf.Bytes()
					finalPacket := make([]byte, 4+len(ipPacket))
					copy(finalPacket[0:4], loopbackHeader)
					copy(finalPacket[4:], ipPacket)
					buf = gopacket.NewSerializeBuffer()
					buf.PrependBytes(len(finalPacket))
					copy(buf.Bytes(), finalPacket)
				}
			} else {
				// Regular interface: Ethernet + IP + UDP
				if m.config.Verbose && packetsProcessed == 1 {
					fmt.Printf("Modifier: Using standard mode (Ethernet + IP + UDP)\n")
				}
				serializeErr = gopacket.SerializeLayers(buf, opts, newEth, newIP, newUDP, gopacket.Payload(payload))
			}

			if serializeErr != nil {
				return fmt.Errorf("failed to serialize packet: %v", serializeErr)
			}

			// Send modified packet
			modifiedPacket := ModifiedPacket{
				Packet: buf.Bytes(),
				Delta:  delta,
				Last:   rawPacket.Last,
			}

			select {
			case out <- modifiedPacket:
				if m.config.Verbose && modifiedPacket.Last {
					fmt.Printf("Modifier: Sent final packet with Last=true to writer\n")
				}
			case <-ctx.Done():
				return ctx.Err()
			}
		}
	}
}

// isLoopbackInterface checks if the interface name indicates a loopback interface.
func isLoopbackInterface(name string) bool {
	name = strings.ToLower(name)
	return name == "lo" || name == "lo0" || strings.HasPrefix(name, "loopback")
}
