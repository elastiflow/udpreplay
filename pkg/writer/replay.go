package writer

import (
	"context"
	"fmt"
	"runtime"
	"sync/atomic"
	"time"

	"github.com/elastiflow/udpreplay/pkg/modifier"
	"github.com/gopacket/gopacket/pcap"
)

// Statistics holds the replay statistics.
type Statistics struct {
	PacketsSent uint64
	BytesSent   uint64
	Errors      uint64
	StartTime   time.Time
	EndTime     time.Time
}

// Config holds the configuration for the packet writer.
type Config struct {
	InterfaceName string
	Preload       bool
	Loop          bool
	LoopDelay     time.Duration
	Verbose       bool
}

// Writer transmits packets to the network interface.
type Writer struct {
	config Config
	handle *pcap.Handle
	stats  Statistics
}

// New creates a new packet writer.
func New(config Config) (*Writer, error) {
	// Open interface for packet injection
	handle, err := pcap.OpenLive(config.InterfaceName, 65536, false, pcap.BlockForever)
	if err != nil {
		return nil, fmt.Errorf("failed to open interface for writing: %v", err)
	}

	return &Writer{
		config: config,
		handle: handle,
	}, nil
}

// Run transmits packets from the input channel.
func (w *Writer) Run(ctx context.Context, in <-chan modifier.ModifiedPacket) (*Statistics, error) {
	// lock to OS thread for better packet timing precision
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	defer w.handle.Close()

	w.stats.StartTime = time.Now()

	var err error
	if w.config.Preload {
		err = w.runPreloadMode(ctx, in)
	} else {
		err = w.runStreamingMode(ctx, in)
	}

	w.stats.EndTime = time.Now()
	return &w.stats, err
}

// runStreamingMode processes packets in streaming mode (no buffering).
func (w *Writer) runStreamingMode(ctx context.Context, in <-chan modifier.ModifiedPacket) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case packet, ok := <-in:
			if !ok {
				// Channel closed
				return nil
			}

			// Apply timing delay
			if packet.Delta > 0 {
				if err := w.preciseDelay(ctx, packet.Delta); err != nil {
					return err
				}
			}

			// Write packet
			if err := w.handle.WritePacketData(packet.Packet); err != nil {
				atomic.AddUint64(&w.stats.Errors, 1)
				if w.config.Verbose {
					fmt.Printf("Writer: Error writing packet: %v\n", err)
				}
				continue
			}

			// Update statistics
			atomic.AddUint64(&w.stats.PacketsSent, 1)
			atomic.AddUint64(&w.stats.BytesSent, uint64(len(packet.Packet)))
		}
	}
}

// runPreloadMode buffers all packets first, then replays them.
func (w *Writer) runPreloadMode(ctx context.Context, in <-chan modifier.ModifiedPacket) error {
	// Phase 1: Buffer all packets
	var packets []modifier.ModifiedPacket
	if w.config.Verbose {
		fmt.Println("Writer: Buffering packets...")
	}

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case packet, ok := <-in:
			if !ok {
				// Channel closed unexpectedly
				return fmt.Errorf("input channel closed before receiving last packet")
			}

			packets = append(packets, packet)

			// Check if this is the last packet
			if packet.Last {
				if w.config.Verbose {
					fmt.Printf("Writer: ")
				}
				fmt.Printf("Buffered %d packets for replay\n", len(packets))
				goto replay
			}
		}
	}

replay:
	// Phase 2: Replay buffered packets
	w.stats.StartTime = time.Now()

	iteration := 0
	for {
		iteration++
		if w.config.Verbose && iteration > 1 {
			fmt.Printf("Writer: Starting iteration %d\n", iteration)
		}

		// Write all packets in the buffer
		for i, packet := range packets {
			select {
			case <-ctx.Done():
				return ctx.Err()
			default:
			}

			// Apply timing delay (skip for first packet in first iteration)
			if !(iteration == 1 && i == 0) && packet.Delta > 0 {
				if err := w.preciseDelay(ctx, packet.Delta); err != nil {
					return err
				}
			}

			// Write packet
			if err := w.handle.WritePacketData(packet.Packet); err != nil {
				atomic.AddUint64(&w.stats.Errors, 1)
				if w.config.Verbose {
					fmt.Printf("Writer: Error writing packet: %v\n", err)
				}
				continue
			}

			// Update statistics
			atomic.AddUint64(&w.stats.PacketsSent, 1)
			atomic.AddUint64(&w.stats.BytesSent, uint64(len(packet.Packet)))
		}

		// If not looping, we're done
		if !w.config.Loop {
			if w.config.Verbose {
				fmt.Printf("Writer: Finished replay (%d packets)\n", len(packets))
			}
			return nil
		}

		// Sleep between iterations if looping
		if w.config.LoopDelay > 0 {
			if w.config.Verbose {
				fmt.Printf("Writer: Sleeping for %v before next iteration\n", w.config.LoopDelay)
			}
			if err := w.preciseDelay(ctx, w.config.LoopDelay); err != nil {
				return err
			}
		}
	}
}

// preciseDelay implements a high-precision delay using time.Timer.
// For very short delays, it uses a combination of timer and busy-wait for better accuracy.
func (w *Writer) preciseDelay(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}

	// For very short delays (< 1ms), use busy-wait for better precision
	if d < time.Millisecond {
		deadline := time.Now().Add(d)
		for time.Now().Before(deadline) {
			select {
			case <-ctx.Done():
				return ctx.Err()
			default:
				// Busy wait
			}
		}
		return nil
	}

	// For longer delays, use timer with drift compensation
	// Split into timer wait (slightly shorter) and busy-wait for remaining time
	timerDuration := d - 100*time.Microsecond
	if timerDuration < 0 {
		timerDuration = 0
	}

	deadline := time.Now().Add(d)

	// Wait using timer
	if timerDuration > 0 {
		timer := time.NewTimer(timerDuration)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		}
	}

	// Busy-wait for remaining time to hit exact deadline
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
			// Busy wait
		}
	}

	return nil
}
