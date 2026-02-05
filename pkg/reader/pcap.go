package reader

import (
	"context"
	"fmt"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/pcap"
)

// RawPacket represents a packet read from the PCAP file.
type RawPacket struct {
	Data      []byte
	Timestamp time.Time
	Last      bool // true if this is the last packet
}

// Config holds the configuration for the PCAP reader.
type Config struct {
	FilePath  string
	Loop      bool          // whether to loop the PCAP
	LoopDelay time.Duration // delay between loop iterations
	Count     int           // packet count limit (0 = no limit)
	Verbose   bool
}

// Reader reads packets from a PCAP file.
type Reader struct {
	config Config
}

// New creates a new PCAP reader.
func New(config Config) (*Reader, error) {
	return &Reader{
		config: config,
	}, nil
}

// Run reads packets from the PCAP file and sends them to the output channel.
func (r *Reader) Run(ctx context.Context, out chan<- RawPacket) error {
	defer close(out)

	iteration := 0

	for {
		iteration++
		if r.config.Verbose && r.config.Loop && iteration > 1 {
			fmt.Printf("Reader: Starting iteration %d\n", iteration)
		}

		if r.config.Verbose {
			fmt.Printf("Reader: Opening PCAP file: %s\n", r.config.FilePath)
		}

		// Open PCAP file
		handle, err := pcap.OpenOffline(r.config.FilePath)
		if err != nil {
			return fmt.Errorf("failed to open PCAP file: %v", err)
		}

		if r.config.Verbose {
			fmt.Printf("Reader: Setting BPF filter for UDP packets\n")
		}

		// Set BPF filter for UDP packets only
		if err := handle.SetBPFFilter("udp"); err != nil {
			handle.Close()
			return fmt.Errorf("failed to set BPF filter: %v", err)
		}

		if r.config.Verbose {
			fmt.Printf("Reader: Starting to read packets from PCAP\n")
		}

		// Read packets from PCAP
		packetSource := gopacket.NewPacketSource(handle, handle.LinkType())
		packetSource.DecodeOptions = gopacket.DecodeOptions{
			Lazy:               true,
			NoCopy:             false,
			SkipDecodeRecovery: true,
		}

		// Use previous packet pattern to only mark the last packet as Last
		var prevPacket *RawPacket
		reachedCountLimit := false
		packetsRead := 0

		for packet := range packetSource.Packets() {
			packetsRead++

			// Check for context cancellation
			select {
			case <-ctx.Done():
				handle.Close()
				return ctx.Err()
			default:
			}

			// If we have a previous packet, send it (not marked as last)
			if prevPacket != nil {
				select {
				case out <- *prevPacket:
				case <-ctx.Done():
					handle.Close()
					return ctx.Err()
				}
			}

			// Process current packet
			data := make([]byte, len(packet.Data()))
			copy(data, packet.Data())

			// Check if we've hit the packet count limit
			if r.config.Count > 0 && packetsRead >= r.config.Count {
				reachedCountLimit = true
				if r.config.Verbose {
					fmt.Printf("Reader: Reached packet count limit (%d)\n", r.config.Count)
				}
			}

			// Store as previous packet (not marked as last yet)
			prevPacket = &RawPacket{
				Data:      data,
				Timestamp: packet.Metadata().Timestamp,
				Last:      false,
			}

			// If we hit count limit, break to send final packet
			if reachedCountLimit {
				break
			}
		}

		handle.Close()

		if r.config.Verbose {
			fmt.Printf("Reader: Finished reading PCAP, total packets read: %d\n", packetsRead)
		}

		// Send the final packet with Last flag set appropriately
		if prevPacket != nil {
			// Mark as Last only if we're not looping
			prevPacket.Last = !r.config.Loop

			if r.config.Verbose {
				fmt.Printf("Reader: Sending final packet (Last=%v)\n", prevPacket.Last)
			}

			select {
			case out <- *prevPacket:
				if r.config.Verbose {
					fmt.Printf("Reader: Final packet sent successfully\n")
				}
			case <-ctx.Done():
				return ctx.Err()
			}
		}

		// Exit if not looping
		if !r.config.Loop {
			if reachedCountLimit {
				if r.config.Verbose {
					fmt.Printf("Reader: ")
				}
				fmt.Printf("Reached packet count limit (%d)\n", r.config.Count)
			} else {
				if r.config.Verbose {
					fmt.Printf("Reader: ")
				}
				fmt.Printf("Finished reading PCAP file (%d packets)\n", packetsRead)
			}
			return nil
		}

		// If looping, sleep before next iteration
		if r.config.LoopDelay > 0 {
			if r.config.Verbose {
				fmt.Printf("Reader: Sleeping for %v before next iteration\n", r.config.LoopDelay)
			}
			select {
			case <-time.After(r.config.LoopDelay):
			case <-ctx.Done():
				return ctx.Err()
			}
		}
	}
}
