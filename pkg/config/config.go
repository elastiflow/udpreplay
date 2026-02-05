package config

import (
	"fmt"
	"net"
	"time"

	"github.com/spf13/pflag"
)

// Config holds the application configuration.
type Config struct {
	// File and Interface
	PcapFile      string
	InterfaceName string

	// Modes
	Preload bool

	// Timing
	TimeDelay       float64 // -1 = fast as possible, 0 = PCAP timing, >0 = fixed delay
	SpeedMultiplier float64

	// Limits
	Count int

	// Looping
	LoopEnabled bool
	LoopDelay   time.Duration

	// Overrides
	DestIP   net.IP
	DestPort uint16

	// Output
	Verbose bool
}

// ParseFlags parses command-line flags and returns a validated Config.
func ParseFlags() (*Config, error) {
	// Define flags
	var (
		pcapFile      = pflag.StringP("file", "f", "", "PCAP file to read (required)")
		preload       = pflag.BoolP("preload", "P", false, "Preload all packets into memory")
		interfaceName = pflag.StringP("interface", "i", "", "Network interface for replay (required)")
		timeDelay     = pflag.Float64P("time", "t", 0.1, "Delay between packets in seconds (0=PCAP timing, -1=fast as possible)")
		speedMult     = pflag.Float64P("speed", "s", 1.0, "Speed multiplier for PCAP timing (only with -t 0)")
		count         = pflag.IntP("count", "c", 0, "Number of packets to replay (0=all)")
		loop          = pflag.Float64P("loop", "l", -1.0, "Replay continuously with delay between iterations (>=0 enables looping)")
		destIP        = pflag.StringP("destination", "d", "0.0.0.0", "Destination IP address (0.0.0.0=use PCAP)")
		destPort      = pflag.IntP("port", "p", 0, "Destination port (0=use PCAP)")
		verbose       = pflag.BoolP("verbose", "v", false, "Verbose output")
		help          = pflag.BoolP("help", "h", false, "Show help message")
	)

	pflag.Parse()

	// Show help
	if *help {
		PrintHelp()
		return nil, fmt.Errorf("help requested")
	}

	// Validate required flags
	if *pcapFile == "" {
		return nil, fmt.Errorf("--file is required")
	}

	if *interfaceName == "" {
		return nil, fmt.Errorf("--interface is required")
	}

	// Validate flag values
	if *speedMult <= 0 {
		return nil, fmt.Errorf("--speed must be greater than 0")
	}

	if *count < 0 {
		return nil, fmt.Errorf("--count cannot be negative")
	}

	if *destPort < 0 || *destPort > 65535 {
		return nil, fmt.Errorf("--port must be between 0 and 65535")
	}

	// Warn about speed multiplier with fixed timing
	if *timeDelay != 0 && *speedMult != 1.0 {
		fmt.Println("Warning: --speed is only effective when --time is 0 (PCAP timing)")
	}

	// Parse destination IP
	var dstIP net.IP
	if *destIP != "0.0.0.0" {
		dstIP = net.ParseIP(*destIP)
		if dstIP == nil {
			return nil, fmt.Errorf("invalid destination IP address: %s", *destIP)
		}
	}

	// Convert loop delay to duration
	loopEnabled := *loop >= 0
	var loopDelay time.Duration
	if loopEnabled {
		loopDelay = time.Duration(*loop * float64(time.Second))
	}

	// Build config
	cfg := &Config{
		PcapFile:        *pcapFile,
		InterfaceName:   *interfaceName,
		Preload:         *preload,
		TimeDelay:       *timeDelay,
		SpeedMultiplier: *speedMult,
		Count:           *count,
		LoopEnabled:     loopEnabled,
		LoopDelay:       loopDelay,
		DestIP:          dstIP,
		DestPort:        uint16(*destPort),
		Verbose:         *verbose,
	}

	return cfg, nil
}

// PrintHelp displays the help message.
func PrintHelp() {
	fmt.Println("udpreplay - Replay UDP packets from PCAP files")
	fmt.Println()
	fmt.Println("Usage:")
	fmt.Println("  sudo udpreplay -f <pcap_file> -i <interface> [options]")
	fmt.Println()
	fmt.Println("Required Flags:")
	fmt.Println("  -f, --file string        PCAP file to read")
	fmt.Println("  -i, --interface string   Network interface for replay")
	fmt.Println()
	fmt.Println("Optional Flags:")
	fmt.Println("  -P, --preload            Preload all packets into memory (default: false)")
	fmt.Println("  -t, --time float         Delay between packets in seconds (default: 0.1)")
	fmt.Println("                           0 = use PCAP timing, -1 = fast as possible")
	fmt.Println("  -s, --speed float        Speed multiplier for PCAP timing (default: 1.0)")
	fmt.Println("                           Only effective with -t 0")
	fmt.Println("  -c, --count int          Number of packets to replay (default: 0 = all)")
	fmt.Println("  -l, --loop float         Loop continuously with delay between iterations")
	fmt.Println("                           (default: -1.0 = no looping, >=0 enables looping)")
	fmt.Println("  -d, --destination string Destination IP override (default: 0.0.0.0 = use PCAP)")
	fmt.Println("  -p, --port int           Destination port override (default: 0 = use PCAP)")
	fmt.Println("  -v, --verbose            Verbose output (default: false)")
	fmt.Println("  -h, --help               Show this help message")
	fmt.Println()
	fmt.Println("Examples:")
	fmt.Println("  # Replay with default 0.1s delay")
	fmt.Println("  sudo udpreplay -f capture.pcap -i en0")
	fmt.Println()
	fmt.Println("  # Replay with original PCAP timing")
	fmt.Println("  sudo udpreplay -f capture.pcap -i en0 -t 0")
	fmt.Println()
	fmt.Println("  # Replay as fast as possible to specific destination")
	fmt.Println("  sudo udpreplay -f capture.pcap -i lo0 -t -1 -d 127.0.0.1 -p 5000")
	fmt.Println()
	fmt.Println("  # Loop continuously with 5 second delay between iterations")
	fmt.Println("  sudo udpreplay -f capture.pcap -i en0 -l 5")
	fmt.Println()
}

// PrintConfig displays the configuration in verbose mode.
func (c *Config) PrintConfig() {
	fmt.Printf("Configuration:\n")
	fmt.Printf("  PCAP file: %s\n", c.PcapFile)
	fmt.Printf("  Interface: %s\n", c.InterfaceName)
	fmt.Printf("  Mode: %s\n", map[bool]string{true: "preload", false: "streaming"}[c.Preload])
	if c.TimeDelay == -1 {
		fmt.Printf("  Timing: as fast as possible\n")
	} else if c.TimeDelay == 0 {
		fmt.Printf("  Timing: PCAP timing (speed: %.2fx)\n", c.SpeedMultiplier)
	} else {
		fmt.Printf("  Timing: fixed %.3fs delay\n", c.TimeDelay)
	}
	if c.LoopEnabled {
		fmt.Printf("  Loop: enabled (delay: %.1fs)\n", c.LoopDelay.Seconds())
	} else {
		fmt.Printf("  Loop: disabled\n")
	}
	if c.Count > 0 {
		fmt.Printf("  Packet limit: %d\n", c.Count)
	}
	if c.DestIP != nil {
		fmt.Printf("  Destination override: %s:%d\n", c.DestIP.String(), c.DestPort)
	}
	fmt.Println()
}
