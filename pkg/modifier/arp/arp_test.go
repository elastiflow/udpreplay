package arp

import (
	"net"
	"testing"

	"github.com/elastiflow/udpreplay/pkg/modifier/gateway"
)

func TestIsOnLocalSubnet(t *testing.T) {
	tests := []struct {
		name     string
		ip       string
		network  string
		expected bool
	}{
		{
			name:     "IP in /24 subnet",
			ip:       "192.168.1.100",
			network:  "192.168.1.0/24",
			expected: true,
		},
		{
			name:     "IP outside /24 subnet",
			ip:       "192.168.2.100",
			network:  "192.168.1.0/24",
			expected: false,
		},
		{
			name:     "IP in /16 subnet",
			ip:       "10.0.50.100",
			network:  "10.0.0.0/16",
			expected: true,
		},
		{
			name:     "IP outside /16 subnet",
			ip:       "10.1.0.1",
			network:  "10.0.0.0/16",
			expected: false,
		},
		{
			name:     "IP at subnet boundary",
			ip:       "192.168.1.255",
			network:  "192.168.1.0/24",
			expected: true,
		},
		{
			name:     "IP is network address",
			ip:       "192.168.1.0",
			network:  "192.168.1.0/24",
			expected: true,
		},
		{
			name:     "Large subnet /8",
			ip:       "10.255.255.254",
			network:  "10.0.0.0/8",
			expected: true,
		},
		{
			name:     "Small subnet /30",
			ip:       "192.168.1.5",
			network:  "192.168.1.4/30",
			expected: true,
		},
		{
			name:     "IP outside small /30 subnet",
			ip:       "192.168.1.8",
			network:  "192.168.1.4/30",
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ip := net.ParseIP(tt.ip)
			_, network, err := net.ParseCIDR(tt.network)
			if err != nil {
				t.Fatalf("failed to parse CIDR: %v", err)
			}

			result := IsOnLocalSubnet(ip, network)
			if result != tt.expected {
				t.Errorf("IsOnLocalSubnet(%s, %s) = %v, want %v", tt.ip, tt.network, result, tt.expected)
			}
		})
	}
}

func TestIsOnLocalSubnet_NilInputs(t *testing.T) {
	_, network, _ := net.ParseCIDR("192.168.1.0/24")
	ip := net.ParseIP("192.168.1.1")

	// Test nil IP
	if IsOnLocalSubnet(nil, network) {
		t.Error("IsOnLocalSubnet(nil, network) should return false")
	}

	// Test nil network
	if IsOnLocalSubnet(ip, nil) {
		t.Error("IsOnLocalSubnet(ip, nil) should return false")
	}

	// Test both nil
	if IsOnLocalSubnet(nil, nil) {
		t.Error("IsOnLocalSubnet(nil, nil) should return false")
	}
}

func TestGetInterfaceNetwork(t *testing.T) {
	// This test requires a real interface, so we'll test with lo0 (loopback)
	// which should exist on most systems

	// Try common loopback interface names
	loopbackNames := []string{"lo0", "lo"}

	for _, name := range loopbackNames {
		network, ip, err := GetInterfaceNetwork(name)
		if err != nil {
			continue // Try next name
		}

		// Loopback should have 127.0.0.1
		if !ip.Equal(net.ParseIP("127.0.0.1")) {
			t.Errorf("GetInterfaceNetwork(%s) returned IP %s, expected 127.0.0.1", name, ip)
		}

		if network == nil {
			t.Errorf("GetInterfaceNetwork(%s) returned nil network", name)
		}

		t.Logf("Loopback interface %s: IP=%s, Network=%s", name, ip, network)
		return
	}

	t.Skip("No loopback interface found (tried lo0, lo)")
}

func TestGetInterfaceNetwork_InvalidInterface(t *testing.T) {
	_, _, err := GetInterfaceNetwork("nonexistent_interface_12345")
	if err == nil {
		t.Error("GetInterfaceNetwork should return error for invalid interface")
	}
}

func TestGetDefaultGateway(t *testing.T) {
	// This test requires network access and a default route
	gateway, err := gateway.GetDefaultGateway("")
	if err != nil {
		t.Skipf("Could not get default gateway (may not have network): %v", err)
	}

	if gateway == nil {
		t.Error("Gateway should not be nil")
	}

	// Gateway should be an IPv4 address
	if gateway.To4() == nil {
		t.Errorf("Gateway %s is not an IPv4 address", gateway)
	}

	t.Logf("Default gateway: %s", gateway)
}
