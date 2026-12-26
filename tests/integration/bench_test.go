package integration

import (
	"context"
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/aminex123/netsentinel/internal/capture"
	"github.com/aminex123/netsentinel/internal/config"
	"github.com/aminex123/netsentinel/internal/metrics"
	"github.com/aminex123/netsentinel/internal/pipeline"
	"github.com/aminex123/netsentinel/internal/store"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
)

func generateBenchPCAP(path string, count int) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	w := pcapgo.NewWriter(f)
	if err := w.WriteFileHeader(512, layers.LinkTypeEthernet); err != nil {
		return err
	}
	base := time.Date(2026, 2, 1, 10, 0, 0, 0, time.UTC)
	gwMAC := net.HardwareAddr{0x00, 0x53, 0x00, 0x00, 0x00, 0x01}
	gwIP := net.IPv4(192, 0, 2, 1).To4()

	buf := make([]byte, 42)
	copy(buf[0:6], gwMAC)
	binary.BigEndian.PutUint16(buf[12:14], 0x0806)
	binary.BigEndian.PutUint16(buf[14:16], 1)
	binary.BigEndian.PutUint16(buf[16:18], 0x0800)
	buf[18] = 6
	buf[19] = 4
	binary.BigEndian.PutUint16(buf[20:22], 1)
	copy(buf[32:38], gwMAC)
	copy(buf[38:42], gwIP)

	for i := 0; i < count; i++ {
		host := byte((i % 200) + 10)
		mac := net.HardwareAddr{0x00, 0x53, 0x00, 0x00, 0x01, host}
		ip := net.IPv4(192, 0, 2, host).To4()
		copy(buf[6:12], mac)
		copy(buf[22:28], mac)
		copy(buf[28:32], ip)
		ci := gopacket.CaptureInfo{
			Timestamp:     base.Add(time.Duration(i) * time.Millisecond),
			CaptureLength: len(buf),
			Length:        len(buf),
		}
		if err := w.WritePacket(ci, buf); err != nil {
			return err
		}
	}
	return nil
}

func runReplayBench(t *testing.T, totalPackets int) {
	t.Helper()
	dir := t.TempDir()
	pcapPath := filepath.Join(dir, "bench.pcap")
	if err := generateBenchPCAP(pcapPath, totalPackets); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(dir, "bench.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	src, err := capture.OpenPCAP(pcapPath)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()

	cfg := config.Default()
	cfg.Network.ExpectedCIDRs = []string{"192.0.2.0/24"}
	cfg.Network.TrustedGateways = []config.TrustedGateway{{IP: "192.0.2.1", MAC: "00:53:00:00:00:01"}}
	_ = cfg.Validate()

	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	var ruBefore, ruAfter syscall.Rusage
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &ruBefore)

	m := metrics.New()
	p := pipeline.New(cfg, src, st, m, nil, "offline", true, nil)
	start := time.Now()
	if err := p.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	elapsed := time.Since(start)
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &ruAfter)
	runtime.ReadMemStats(&after)

	cpuUser := time.Duration(ruAfter.Utime.Nano() - ruBefore.Utime.Nano())
	cpuSys := time.Duration(ruAfter.Stime.Nano() - ruBefore.Stime.Nano())
	snap := m.Snapshot()
	pps := float64(snap.PacketsParsed) / elapsed.Seconds()
	totalAllocMB := float64(after.TotalAlloc-before.TotalAlloc) / (1024 * 1024)
	heapAllocMB := float64(after.HeapAlloc) / (1024 * 1024)
	t.Logf("OFFLINE_REPLAY packets=%d elapsed=%s throughput=%.0f pkt/s cpu_user=%s cpu_sys=%s total_alloc=%.2f MiB heap_alloc=%.2f MiB last_lag=%.3f ms queue_drops=%d persist_drops=%d kernel_drops=%d parser_errors=%d",
		snap.PacketsParsed, elapsed.Round(time.Millisecond), pps,
		cpuUser.Round(time.Millisecond), cpuSys.Round(time.Millisecond),
		totalAllocMB, heapAllocMB, snap.ProcessingLagMS,
		snap.QueueDrops, snap.PersistQueueDrops, snap.KernelDrops, snap.ParserErrors)

	if snap.PacketsParsed != uint64(totalPackets) {
		t.Fatalf("expected %d parsed packets, got %d", totalPackets, snap.PacketsParsed)
	}
	if snap.QueueDrops != 0 || snap.PersistQueueDrops != 0 {
		t.Fatalf("expected 0 drops in offline replay, got queue=%d persist=%d", snap.QueueDrops, snap.PersistQueueDrops)
	}
}

func TestOfflineReplayMetrics(t *testing.T) {
	if testing.Short() {
		runReplayBench(t, 2500)
		return
	}
	sizes := []int{10_000}
	switch os.Getenv("BENCH_SCALES") {
	case "all":
		sizes = []int{10_000, 100_000, 1_000_000}
	case "10k100k":
		sizes = []int{10_000, 100_000}
	}
	for _, n := range sizes {
		n := n
		t.Run(strconv.Itoa(n), func(t *testing.T) {
			runReplayBench(t, n)
		})
	}
}
