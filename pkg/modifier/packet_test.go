package modifier

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/elastiflow/udpreplay/pkg/reader"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

// TestIsLoopbackInterface tests the loopback interface detection
func TestIsLoopbackInterface(t *testing.T) {
	tests := []struct {
		name     string
		iface    string
		expected bool
	}{
		{
			name:     "lo",
			iface:    "lo",
			expected: true,
		},
		{
			name:     "lo0",
			iface:    "lo0",
			expected: true,
		},
		{
			name:     "Loopback uppercase",
			iface:    "Loopback",
			expected: true,
		},
		{
			name:     "LOOPBACK all caps",
			iface:    "LOOPBACK",
			expected: true,
		},
		{
			name:     "LO uppercase",
			iface:    "LO",
			expected: true,
		},
		{
			name:     "LO0 uppercase",
			iface:    "LO0",
			expected: true,
		},
		{
			name:     "loopback0",
			iface:    "loopback0",
			expected: true,
		},
		{
			name:     "eth0 not loopback",
			iface:    "eth0",
			expected: false,
		},
		{
			name:     "en0 not loopback",
			iface:    "en0",
			expected: false,
		},
		{
			name:     "wlan0 not loopback",
			iface:    "wlan0",
			expected: false,
		},
		{
			name:     "enp0s3 not loopback",
			iface:    "enp0s3",
			expected: false,
		},
		{
			name:     "empty string",
			iface:    "",
			expected: false,
		},
		{
			name:     "local contains lo but not loopback",
			iface:    "local0",
			expected: false,
		},
		{
			name:     "close but not quite lo",
			iface:    "lo1",
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := isLoopbackInterface(tt.iface)
			if result != tt.expected {
				t.Errorf("isLoopbackInterface(%q) = %v, want %v", tt.iface, result, tt.expected)
			}
		})
	}
}

// Helper function to create a test UDP packet
func createTestUDPPacket(srcIP, dstIP string, srcPort, dstPort uint16, payload []byte) []byte {
	// Create layers
	eth := &layers.Ethernet{
		SrcMAC:       net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55},
		DstMAC:       net.HardwareAddr{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF},
		EthernetType: layers.EthernetTypeIPv4,
	}

	ip := &layers.IPv4{
		Version:  4,
		IHL:      5,
		TTL:      64,
		Protocol: layers.IPProtocolUDP,
		SrcIP:    net.ParseIP(srcIP).To4(),
		DstIP:    net.ParseIP(dstIP).To4(),
	}

	udp := &layers.UDP{
		SrcPort: layers.UDPPort(srcPort),
		DstPort: layers.UDPPort(dstPort),
	}

	// Set network layer for checksum calculation
	udp.SetNetworkLayerForChecksum(ip)

	// Serialize
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{
		FixLengths:       true,
		ComputeChecksums: true,
	}

	err := gopacket.SerializeLayers(buf, opts, eth, ip, udp, gopacket.Payload(payload))
	if err != nil {
		panic(err)
	}

	return buf.Bytes()
}

// Helper function to parse UDP packet (handles both regular and loopback formats)
func parseUDPPacket(data []byte, isLoopback bool) (*layers.Ethernet, *layers.IPv4, *layers.UDP, []byte, error) {
	var packet gopacket.Packet

	if isLoopback {
		// Skip 4-byte loopback header
		if len(data) < 4 {
			return nil, nil, nil, nil, nil
		}
		packet = gopacket.NewPacket(data[4:], layers.LayerTypeIPv4, gopacket.Default)
	} else {
		packet = gopacket.NewPacket(data, layers.LayerTypeEthernet, gopacket.Default)
	}

	var eth *layers.Ethernet
	var ip *layers.IPv4
	var udp *layers.UDP
	var payload []byte

	if !isLoopback {
		if ethLayer := packet.Layer(layers.LayerTypeEthernet); ethLayer != nil {
			eth, _ = ethLayer.(*layers.Ethernet)
		}
	}

	if ipLayer := packet.Layer(layers.LayerTypeIPv4); ipLayer != nil {
		ip, _ = ipLayer.(*layers.IPv4)
	}

	if udpLayer := packet.Layer(layers.LayerTypeUDP); udpLayer != nil {
		udp, _ = udpLayer.(*layers.UDP)
		payload = udp.Payload
	}

	return eth, ip, udp, payload, nil
}

// TestTimeDeltaCalculation tests the time delta calculation in different modes
func TestTimeDeltaCalculation(t *testing.T) {
	tests := []struct {
		name            string
		timeMode        float64
		speedMultiplier float64
		timestamps      []time.Time
		expectedDeltas  []time.Duration
	}{
		{
			name:            "fast as possible mode",
			timeMode:        -1,
			speedMultiplier: 1.0,
			timestamps: []time.Time{
				time.Unix(1000, 0),
				time.Unix(1000, 100000000), // +100ms
				time.Unix(1000, 200000000), // +100ms
			},
			expectedDeltas: []time.Duration{0, 0, 0},
		},
		{
			name:            "PCAP timing mode with speed 1x",
			timeMode:        0,
			speedMultiplier: 1.0,
			timestamps: []time.Time{
				time.Unix(1000, 0),
				time.Unix(1000, 100000000), // +100ms
				time.Unix(1000, 300000000), // +200ms from prev
			},
			expectedDeltas: []time.Duration{
				0,
				100 * time.Millisecond,
				200 * time.Millisecond,
			},
		},
		{
			name:            "PCAP timing mode with speed 2x",
			timeMode:        0,
			speedMultiplier: 2.0,
			timestamps: []time.Time{
				time.Unix(1000, 0),
				time.Unix(1000, 100000000), // +100ms
				time.Unix(1000, 300000000), // +200ms from prev
			},
			expectedDeltas: []time.Duration{
				0,
				50 * time.Millisecond,  // 100ms / 2
				100 * time.Millisecond, // 200ms / 2
			},
		},
		{
			name:            "PCAP timing mode with speed 0.5x (slower)",
			timeMode:        0,
			speedMultiplier: 0.5,
			timestamps: []time.Time{
				time.Unix(1000, 0),
				time.Unix(1000, 100000000), // +100ms
				time.Unix(1000, 200000000), // +100ms from prev
			},
			expectedDeltas: []time.Duration{
				0,
				200 * time.Millisecond, // 100ms / 0.5
				200 * time.Millisecond, // 100ms / 0.5
			},
		},
		{
			name:            "fixed delay mode 0.5 seconds",
			timeMode:        0.5,
			speedMultiplier: 1.0,
			timestamps: []time.Time{
				time.Unix(1000, 0),
				time.Unix(1000, 100000000),
				time.Unix(1002, 0),
			},
			expectedDeltas: []time.Duration{
				500 * time.Millisecond,
				500 * time.Millisecond,
				500 * time.Millisecond,
			},
		},
		{
			name:            "fixed delay mode 1.0 second",
			timeMode:        1.0,
			speedMultiplier: 1.0,
			timestamps: []time.Time{
				time.Unix(1000, 0),
				time.Unix(1000, 50000000),
			},
			expectedDeltas: []time.Duration{
				1 * time.Second,
				1 * time.Second,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Create a mock modifier with test configuration
			m := &Modifier{
				config: Config{
					TimeMode:        tt.timeMode,
					SpeedMultiplier: tt.speedMultiplier,
					Verbose:         false,
				},
				srcMAC:     net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55},
				dstMAC:     net.HardwareAddr{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF},
				isLoopback: false,
			}

			// Create input and output channels
			ctx := context.Background()
			in := make(chan reader.RawPacket, len(tt.timestamps))
			out := make(chan ModifiedPacket, len(tt.timestamps))

			// Send test packets
			payload := []byte("test payload")
			for i, ts := range tt.timestamps {
				packetData := createTestUDPPacket("192.168.1.10", "192.168.1.20", 1234, 5678, payload)
				in <- reader.RawPacket{
					Data:      packetData,
					Timestamp: ts,
					Last:      i == len(tt.timestamps)-1,
				}
			}
			close(in)

			// Run modifier in goroutine
			go func() {
				if err := m.Run(ctx, in, out); err != nil {
					t.Errorf("Run() error: %v", err)
				}
			}()

			// Collect results
			var deltas []time.Duration
			for modPacket := range out {
				deltas = append(deltas, modPacket.Delta)
			}

			// Verify deltas
			if len(deltas) != len(tt.expectedDeltas) {
				t.Fatalf("got %d deltas, want %d", len(deltas), len(tt.expectedDeltas))
			}

			for i, delta := range deltas {
				// Allow small tolerance for timing calculations
				tolerance := time.Microsecond
				diff := delta - tt.expectedDeltas[i]
				if diff < 0 {
					diff = -diff
				}
				if diff > tolerance {
					t.Errorf("delta[%d] = %v, want %v", i, delta, tt.expectedDeltas[i])
				}
			}
		})
	}
}

// TestPacketModification tests packet field modifications
func TestPacketModification(t *testing.T) {
	tests := []struct {
		name         string
		config       Config
		srcIP        string
		srcPort      uint16
		dstIP        string
		dstPort      uint16
		expectedIP   string
		expectedPort uint16
	}{
		{
			name: "no overrides - preserve original",
			config: Config{
				DestIP:          nil,
				DestPort:        0,
				TimeMode:        -1,
				SpeedMultiplier: 1.0,
			},
			srcIP:        "192.168.1.10",
			srcPort:      1234,
			dstIP:        "192.168.1.20",
			dstPort:      5678,
			expectedIP:   "192.168.1.20",
			expectedPort: 5678,
		},
		{
			name: "override destination IP only",
			config: Config{
				DestIP:          net.ParseIP("10.0.0.100"),
				DestPort:        0,
				TimeMode:        -1,
				SpeedMultiplier: 1.0,
			},
			srcIP:        "192.168.1.10",
			srcPort:      1234,
			dstIP:        "192.168.1.20",
			dstPort:      5678,
			expectedIP:   "10.0.0.100",
			expectedPort: 5678,
		},
		{
			name: "override destination port only",
			config: Config{
				DestIP:          nil,
				DestPort:        9999,
				TimeMode:        -1,
				SpeedMultiplier: 1.0,
			},
			srcIP:        "192.168.1.10",
			srcPort:      1234,
			dstIP:        "192.168.1.20",
			dstPort:      5678,
			expectedIP:   "192.168.1.20",
			expectedPort: 9999,
		},
		{
			name: "override both IP and port",
			config: Config{
				DestIP:          net.ParseIP("172.16.0.50"),
				DestPort:        8080,
				TimeMode:        -1,
				SpeedMultiplier: 1.0,
			},
			srcIP:        "192.168.1.10",
			srcPort:      1234,
			dstIP:        "192.168.1.20",
			dstPort:      5678,
			expectedIP:   "172.16.0.50",
			expectedPort: 8080,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Create a mock modifier
			m := &Modifier{
				config:     tt.config,
				srcMAC:     net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55},
				dstMAC:     net.HardwareAddr{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF},
				isLoopback: false,
			}

			// Create input and output channels
			ctx := context.Background()
			in := make(chan reader.RawPacket, 1)
			out := make(chan ModifiedPacket, 1)

			// Create test packet
			payload := []byte("test payload data")
			packetData := createTestUDPPacket(tt.srcIP, tt.dstIP, tt.srcPort, tt.dstPort, payload)

			in <- reader.RawPacket{
				Data:      packetData,
				Timestamp: time.Now(),
				Last:      true,
			}
			close(in)

			// Run modifier
			go func() {
				if err := m.Run(ctx, in, out); err != nil {
					t.Errorf("Run() error: %v", err)
				}
			}()

			// Get modified packet
			modPacket := <-out

			// Parse modified packet
			eth, ip, udp, modPayload, err := parseUDPPacket(modPacket.Packet, false)
			if err != nil {
				t.Fatalf("failed to parse modified packet: %v", err)
			}

			// Verify Ethernet layer
			if eth == nil {
				t.Fatal("Ethernet layer is nil")
			}
			if eth.SrcMAC.String() != m.srcMAC.String() {
				t.Errorf("SrcMAC = %v, want %v", eth.SrcMAC, m.srcMAC)
			}

			// Verify IP layer
			if ip == nil {
				t.Fatal("IP layer is nil")
			}
			if ip.DstIP.String() != tt.expectedIP {
				t.Errorf("DstIP = %v, want %v", ip.DstIP, tt.expectedIP)
			}
			if ip.SrcIP.String() != tt.srcIP {
				t.Errorf("SrcIP = %v, want %v (should be preserved)", ip.SrcIP, tt.srcIP)
			}
			if ip.TTL != 64 {
				t.Errorf("TTL = %d, want 64 (should be reset)", ip.TTL)
			}

			// Verify UDP layer
			if udp == nil {
				t.Fatal("UDP layer is nil")
			}
			if uint16(udp.DstPort) != tt.expectedPort {
				t.Errorf("DstPort = %v, want %v", udp.DstPort, tt.expectedPort)
			}
			if uint16(udp.SrcPort) != tt.srcPort {
				t.Errorf("SrcPort = %v, want %v (should be preserved)", udp.SrcPort, tt.srcPort)
			}

			// Verify payload is preserved
			if string(modPayload) != string(payload) {
				t.Errorf("payload = %q, want %q", modPayload, payload)
			}
		})
	}
}

// TestLoopbackSerialization tests loopback vs regular interface serialization
func TestLoopbackSerialization(t *testing.T) {
	tests := []struct {
		name       string
		isLoopback bool
	}{
		{
			name:       "regular interface",
			isLoopback: false,
		},
		{
			name:       "loopback interface",
			isLoopback: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Create modifier
			m := &Modifier{
				config: Config{
					TimeMode:        -1,
					SpeedMultiplier: 1.0,
					Verbose:         false,
				},
				srcMAC:     net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55},
				dstMAC:     net.HardwareAddr{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF},
				isLoopback: tt.isLoopback,
			}

			// Create channels
			ctx := context.Background()
			in := make(chan reader.RawPacket, 1)
			out := make(chan ModifiedPacket, 1)

			// Create test packet
			payload := []byte("loopback test")
			packetData := createTestUDPPacket("127.0.0.1", "127.0.0.1", 5000, 6000, payload)

			in <- reader.RawPacket{
				Data:      packetData,
				Timestamp: time.Now(),
				Last:      true,
			}
			close(in)

			// Run modifier
			go func() {
				if err := m.Run(ctx, in, out); err != nil {
					t.Errorf("Run() error: %v", err)
				}
			}()

			// Get result
			modPacket := <-out

			if tt.isLoopback {
				// Verify loopback header (4 bytes, AF_INET = 2)
				if len(modPacket.Packet) < 4 {
					t.Fatal("loopback packet too short")
				}
				header := modPacket.Packet[0:4]
				if header[0] != 0x02 || header[1] != 0x00 || header[2] != 0x00 || header[3] != 0x00 {
					t.Errorf("loopback header = %v, want [0x02 0x00 0x00 0x00]", header)
				}

				// Parse the IP layer (skip 4-byte header)
				_, ip, udp, modPayload, err := parseUDPPacket(modPacket.Packet, true)
				if err != nil {
					t.Fatalf("failed to parse loopback packet: %v", err)
				}
				if ip == nil {
					t.Fatal("IP layer is nil in loopback packet")
				}
				if udp == nil {
					t.Fatal("UDP layer is nil in loopback packet")
				}
				if string(modPayload) != string(payload) {
					t.Errorf("loopback payload = %q, want %q", modPayload, payload)
				}
			} else {
				// Regular interface - should have Ethernet header
				eth, ip, udp, modPayload, err := parseUDPPacket(modPacket.Packet, false)
				if err != nil {
					t.Fatalf("failed to parse regular packet: %v", err)
				}
				if eth == nil {
					t.Fatal("Ethernet layer is nil in regular packet")
				}
				if ip == nil {
					t.Fatal("IP layer is nil in regular packet")
				}
				if udp == nil {
					t.Fatal("UDP layer is nil in regular packet")
				}
				if string(modPayload) != string(payload) {
					t.Errorf("regular payload = %q, want %q", modPayload, payload)
				}
			}
		})
	}
}

// TestContextCancellation tests graceful shutdown on context cancellation
func TestContextCancellation(t *testing.T) {
	m := &Modifier{
		config: Config{
			TimeMode:        -1,
			SpeedMultiplier: 1.0,
			Verbose:         false,
		},
		srcMAC:     net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55},
		dstMAC:     net.HardwareAddr{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF},
		isLoopback: false,
	}

	ctx, cancel := context.WithCancel(context.Background())
	in := make(chan reader.RawPacket, 10)
	out := make(chan ModifiedPacket, 10)

	// Send a few packets
	payload := []byte("test")
	for i := 0; i < 5; i++ {
		packetData := createTestUDPPacket("192.168.1.1", "192.168.1.2", 1000, 2000, payload)
		in <- reader.RawPacket{
			Data:      packetData,
			Timestamp: time.Now(),
			Last:      false,
		}
	}

	// Run modifier
	done := make(chan error, 1)
	go func() {
		done <- m.Run(ctx, in, out)
	}()

	// Read one packet then cancel
	<-out
	cancel()

	// Wait for completion
	err := <-done
	if err != context.Canceled {
		t.Errorf("expected context.Canceled error, got: %v", err)
	}

	// Verify output channel is closed
	_, ok := <-out
	for ok {
		_, ok = <-out
	}
}

// TestLastFlagPropagation tests that Last flag is correctly propagated
func TestLastFlagPropagation(t *testing.T) {
	m := &Modifier{
		config: Config{
			TimeMode:        -1,
			SpeedMultiplier: 1.0,
			Verbose:         false,
		},
		srcMAC:     net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55},
		dstMAC:     net.HardwareAddr{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF},
		isLoopback: false,
	}

	ctx := context.Background()
	in := make(chan reader.RawPacket, 5)
	out := make(chan ModifiedPacket, 5)

	// Send packets with Last flag on the final one
	payload := []byte("test")
	for i := 0; i < 5; i++ {
		packetData := createTestUDPPacket("192.168.1.1", "192.168.1.2", 1000, 2000, payload)
		in <- reader.RawPacket{
			Data:      packetData,
			Timestamp: time.Now(),
			Last:      i == 4, // Last packet
		}
	}
	close(in)

	// Run modifier
	go func() {
		if err := m.Run(ctx, in, out); err != nil {
			t.Errorf("Run() error: %v", err)
		}
	}()

	// Verify Last flag
	count := 0
	lastFlagSet := false
	for modPacket := range out {
		count++
		if modPacket.Last {
			if count != 5 {
				t.Errorf("Last flag set on packet %d, expected on packet 5", count)
			}
			lastFlagSet = true
		}
	}

	if count != 5 {
		t.Errorf("got %d packets, want 5", count)
	}
	if !lastFlagSet {
		t.Error("Last flag was never set")
	}
}

// TestMACAddressHandling tests MAC address handling with and without overrides
func TestMACAddressHandling(t *testing.T) {
	originalDstMAC := net.HardwareAddr{0x11, 0x22, 0x33, 0x44, 0x55, 0x66}

	tests := []struct {
		name           string
		destIPOverride net.IP
		expectedDstMAC net.HardwareAddr
		description    string
	}{
		{
			name:           "no override - use original MAC",
			destIPOverride: nil,
			expectedDstMAC: originalDstMAC,
			description:    "when no IP override, should preserve original destination MAC",
		},
		{
			name:           "with IP override - use configured MAC",
			destIPOverride: net.ParseIP("10.0.0.1"),
			expectedDstMAC: net.HardwareAddr{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF},
			description:    "when IP override exists, should use modifier's destination MAC",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := &Modifier{
				config: Config{
					DestIP:          tt.destIPOverride,
					TimeMode:        -1,
					SpeedMultiplier: 1.0,
					Verbose:         false,
				},
				srcMAC:     net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55},
				dstMAC:     net.HardwareAddr{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF},
				isLoopback: false,
			}

			ctx := context.Background()
			in := make(chan reader.RawPacket, 1)
			out := make(chan ModifiedPacket, 1)

			// Create packet with specific destination MAC
			eth := &layers.Ethernet{
				SrcMAC:       net.HardwareAddr{0x00, 0x00, 0x00, 0x00, 0x00, 0x01},
				DstMAC:       originalDstMAC,
				EthernetType: layers.EthernetTypeIPv4,
			}

			ip := &layers.IPv4{
				Version:  4,
				IHL:      5,
				TTL:      64,
				Protocol: layers.IPProtocolUDP,
				SrcIP:    net.ParseIP("192.168.1.1").To4(),
				DstIP:    net.ParseIP("192.168.1.2").To4(),
			}

			udp := &layers.UDP{
				SrcPort: 1234,
				DstPort: 5678,
			}
			udp.SetNetworkLayerForChecksum(ip)

			buf := gopacket.NewSerializeBuffer()
			opts := gopacket.SerializeOptions{
				FixLengths:       true,
				ComputeChecksums: true,
			}
			gopacket.SerializeLayers(buf, opts, eth, ip, udp, gopacket.Payload([]byte("test")))

			in <- reader.RawPacket{
				Data:      buf.Bytes(),
				Timestamp: time.Now(),
				Last:      true,
			}
			close(in)

			// Run modifier
			go func() {
				if err := m.Run(ctx, in, out); err != nil {
					t.Errorf("Run() error: %v", err)
				}
			}()

			// Check result
			modPacket := <-out
			ethMod, _, _, _, _ := parseUDPPacket(modPacket.Packet, false)

			if ethMod == nil {
				t.Fatal("Ethernet layer is nil")
			}

			if ethMod.DstMAC.String() != tt.expectedDstMAC.String() {
				t.Errorf("%s: DstMAC = %v, want %v", tt.description, ethMod.DstMAC, tt.expectedDstMAC)
			}
		})
	}
}

// TestPayloadPreservation tests that UDP payload is preserved through modification
func TestPayloadPreservation(t *testing.T) {
	payloads := [][]byte{
		[]byte("simple text"),
		[]byte{0x00, 0x01, 0x02, 0x03, 0xFF, 0xFE}, // binary data
		[]byte(""),                                       // empty payload
		[]byte(string(make([]byte, 1000))),               // large payload
		[]byte("special chars: \x00\x01\x02\n\r\t"),      // special characters
		[]byte("NetFlow or sFlow data would go here..."), // typical use case
	}

	for i, payload := range payloads {
		t.Run(string(rune('A'+i)), func(t *testing.T) {
			m := &Modifier{
				config: Config{
					TimeMode:        -1,
					SpeedMultiplier: 1.0,
					Verbose:         false,
				},
				srcMAC:     net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55},
				dstMAC:     net.HardwareAddr{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF},
				isLoopback: false,
			}

			ctx := context.Background()
			in := make(chan reader.RawPacket, 1)
			out := make(chan ModifiedPacket, 1)

			packetData := createTestUDPPacket("192.168.1.1", "192.168.1.2", 1000, 2000, payload)
			in <- reader.RawPacket{
				Data:      packetData,
				Timestamp: time.Now(),
				Last:      true,
			}
			close(in)

			go func() {
				if err := m.Run(ctx, in, out); err != nil {
					t.Errorf("Run() error: %v", err)
				}
			}()

			modPacket := <-out
			_, _, _, modPayload, _ := parseUDPPacket(modPacket.Packet, false)

			if len(modPayload) != len(payload) {
				t.Errorf("payload length = %d, want %d", len(modPayload), len(payload))
			}

			if string(modPayload) != string(payload) {
				t.Errorf("payload content mismatch")
			}
		})
	}
}
