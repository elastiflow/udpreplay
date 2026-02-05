package reader

import (
	"context"
	"testing"
	"time"
)

func TestReaderBasic(t *testing.T) {
	config := Config{
		FilePath: "../../testdata/sflow_1s.pcap",
		Loop:     false,
		Count:    5,
		Verbose:  false,
	}

	reader, err := New(config)
	if err != nil {
		t.Fatalf("Failed to create reader: %v", err)
	}

	ctx := context.Background()
	out := make(chan RawPacket, 10)

	go func() {
		if err := reader.Run(ctx, out); err != nil {
			t.Errorf("Reader error: %v", err)
		}
	}()

	count := 0
	var lastTimestamp time.Time
	for packet := range out {
		count++
		if len(packet.Data) == 0 {
			t.Error("Received empty packet")
		}
		if packet.Timestamp.IsZero() {
			t.Error("Received packet with zero timestamp")
		}
		if !lastTimestamp.IsZero() && packet.Timestamp.Before(lastTimestamp) {
			t.Error("Timestamps out of order")
		}
		lastTimestamp = packet.Timestamp

		if count == 5 && !packet.Last {
			t.Error("Expected last packet to be marked as Last")
		}
	}

	if count != 5 {
		t.Errorf("Expected 5 packets, got %d", count)
	}
}

func TestReaderNoCount(t *testing.T) {
	config := Config{
		FilePath: "../../testdata/sflow_1s.pcap",
		Loop:     false,
		Count:    0,
		Verbose:  false,
	}

	reader, err := New(config)
	if err != nil {
		t.Fatalf("Failed to create reader: %v", err)
	}

	ctx := context.Background()
	out := make(chan RawPacket, 100)

	go func() {
		if err := reader.Run(ctx, out); err != nil {
			t.Errorf("Reader error: %v", err)
		}
	}()

	count := 0
	for packet := range out {
		count++
		if len(packet.Data) == 0 {
			t.Error("Received empty packet")
		}
	}

	if count == 0 {
		t.Error("Expected at least one packet")
	}
	t.Logf("Read %d packets from PCAP file", count)
}

func TestReaderCancellation(t *testing.T) {
	config := Config{
		FilePath: "../../testdata/sflow_1s.pcap",
		Loop:     false,
		Count:    0,
		Verbose:  false,
	}

	reader, err := New(config)
	if err != nil {
		t.Fatalf("Failed to create reader: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	out := make(chan RawPacket, 10)

	done := make(chan error, 1)
	go func() {
		done <- reader.Run(ctx, out)
	}()

	// Read a couple packets then cancel
	count := 0
	for packet := range out {
		count++
		if count == 2 {
			cancel()
			break
		}
		_ = packet
	}

	// Drain remaining packets
	for range out {
	}

	err = <-done
	if err != context.Canceled {
		t.Errorf("Expected context.Canceled error, got: %v", err)
	}
}
