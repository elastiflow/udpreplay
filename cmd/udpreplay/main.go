package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"sync"
	"syscall"

	"github.com/elastiflow/udpreplay/pkg/config"
	"github.com/elastiflow/udpreplay/pkg/modifier"
	"github.com/elastiflow/udpreplay/pkg/reader"
	"github.com/elastiflow/udpreplay/pkg/writer"
)

const (
	channelBufferSize = 128
)

func main() {
	// read and validate flags
	cfg, err := config.ParseFlags()
	if err != nil {
		if err.Error() == "help requested" {
			os.Exit(0)
		}
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		config.PrintHelp()
		os.Exit(1)
	}
	cfg.PrintConfig()

	// create context for graceful shutdown
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// handle OS signals
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigChan
		fmt.Println("\nReceived shutdown signal, stopping...")
		cancel()
	}()

	// create channels
	rawPacketChan := make(chan reader.RawPacket, channelBufferSize)
	modifiedPacketChan := make(chan modifier.ModifiedPacket, channelBufferSize)

	// create PCAP reader
	readerConfig := reader.Config{
		FilePath:  cfg.PcapFile,
		Loop:      cfg.LoopEnabled && !cfg.Preload, // Only reader loops in streaming mode
		LoopDelay: cfg.LoopDelay,
		Count:     cfg.Count,
		Verbose:   cfg.Verbose,
	}

	pcapReader, err := reader.New(readerConfig)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error creating reader: %v\n", err)
		os.Exit(1)
	}

	// create packet modifier
	modifierConfig := modifier.Config{
		InterfaceName:   cfg.InterfaceName,
		DestIP:          cfg.DestIP,
		DestPort:        cfg.DestPort,
		TimeMode:        cfg.TimeDelay,
		SpeedMultiplier: cfg.SpeedMultiplier,
		Verbose:         cfg.Verbose,
	}

	packetModifier, err := modifier.New(modifierConfig)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error creating modifier: %v\n", err)
		os.Exit(1)
	}

	// create packet writer
	writerConfig := writer.Config{
		InterfaceName: cfg.InterfaceName,
		Preload:       cfg.Preload,
		Loop:          cfg.LoopEnabled,
		LoopDelay:     cfg.LoopDelay,
		Verbose:       cfg.Verbose,
	}

	packetWriter, err := writer.New(writerConfig)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error creating writer: %v\n", err)
		os.Exit(1)
	}

	var wg sync.WaitGroup

	// start packet writer
	wg.Add(1)
	var writerStats *writer.Statistics
	var writerErr error
	go func() {
		defer wg.Done()
		writerStats, writerErr = packetWriter.Run(ctx, modifiedPacketChan)
		if writerErr != nil && writerErr != context.Canceled {
			fmt.Fprintf(os.Stderr, "Writer error: %v\n", writerErr)
			cancel()
		}
	}()

	// start packet modifier
	wg.Add(1)
	var modifierErr error
	go func() {
		defer wg.Done()
		modifierErr = packetModifier.Run(ctx, rawPacketChan, modifiedPacketChan)
		if modifierErr != nil && modifierErr != context.Canceled {
			fmt.Fprintf(os.Stderr, "Modifier error: %v\n", modifierErr)
			cancel()
		}
	}()

	// start PCAP reader
	wg.Add(1)
	var readerErr error
	go func() {
		defer wg.Done()
		readerErr = pcapReader.Run(ctx, rawPacketChan)
		if readerErr != nil && readerErr != context.Canceled {
			fmt.Fprintf(os.Stderr, "Reader error: %v\n", readerErr)
			cancel()
		}
	}()

	wg.Wait()

	// check for errors
	if readerErr != nil && readerErr != context.Canceled {
		fmt.Fprintf(os.Stderr, "Reader error: %v\n", readerErr)
	}
	if modifierErr != nil && modifierErr != context.Canceled {
		fmt.Fprintf(os.Stderr, "Modifier error: %v\n", modifierErr)
	}
	if writerErr != nil && writerErr != context.Canceled {
		fmt.Fprintf(os.Stderr, "Writer error: %v\n", writerErr)
	}

	// display stats
	if writerStats != nil {
		duration := writerStats.EndTime.Sub(writerStats.StartTime)
		rate := float64(writerStats.PacketsSent) / duration.Seconds()

		fmt.Printf("\nReplay complete:\n")
		fmt.Printf("  Packets sent: %d\n", writerStats.PacketsSent)
		fmt.Printf("  Bytes sent:   %d\n", writerStats.BytesSent)
		fmt.Printf("  Errors:       %d\n", writerStats.Errors)
		fmt.Printf("  Duration:     %.2fs\n", duration.Seconds())
		fmt.Printf("  Rate:         %.1f packets/sec\n", rate)
	}
}
