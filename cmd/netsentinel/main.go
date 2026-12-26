package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/aminex123/netsentinel/internal/api"
	"github.com/aminex123/netsentinel/internal/capture"
	"github.com/aminex123/netsentinel/internal/config"
	"github.com/aminex123/netsentinel/internal/fixtures"
	"github.com/aminex123/netsentinel/internal/metrics"
	"github.com/aminex123/netsentinel/internal/pipeline"
	"github.com/aminex123/netsentinel/internal/report"
	"github.com/aminex123/netsentinel/internal/store"
	"github.com/aminex123/netsentinel/internal/webembed"
)

var (
	version = "0.1.0-rc1"
	commit  = "dev"
)

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	cmd := os.Args[1]
	args := os.Args[2:]

	var err error
	switch cmd {
	case "interfaces":
		err = cmdInterfaces()
	case "monitor":
		err = cmdMonitor(args, logger)
	case "analyze":
		err = cmdAnalyze(args, logger)
	case "serve":
		err = cmdServe(args, logger)
	case "demo":
		err = cmdDemo(args, logger)
	case "report":
		err = cmdReport(args)
	case "gen-fixtures":
		err = cmdGenFixtures(args)
	case "version":
		fmt.Printf("netsentinel %s (commit %s)\n", version, commit)
	case "-h", "--help", "help":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", cmd)
		printUsage()
		os.Exit(1)
	}

	if err != nil {
		logger.Error("command failed", "cmd", cmd, "err", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Print(`NetSentinel — passive, local-first LAN security monitor

Usage:
  netsentinel interfaces                         List available network interfaces
  netsentinel monitor --interface IFACE [flags]  Passive live capture (+ dashboard unless --no-ui)
  netsentinel analyze --pcap FILE [flags]        Deterministic offline PCAP/PCAPNG replay
  netsentinel serve --db PATH [flags]            Serve dashboard/API over an existing SQLite DB
  netsentinel demo [flags]                       Generate synthetic fixtures, replay, and serve UI
  netsentinel report --format json|csv [flags]   Export payload-free metadata report
  netsentinel gen-fixtures --dir PATH            Generate synthetic test PCAP fixtures
  netsentinel version                            Print version info
`)
}

func cmdInterfaces() error {
	ifaces, err := capture.ListInterfacesStdlib()
	if err != nil {
		return err
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(ifaces)
}

func cmdMonitor(args []string, logger *slog.Logger) error {
	fs := flag.NewFlagSet("monitor", flag.ContinueOnError)
	iface := fs.String("interface", "", "Network interface to capture passively (required)")
	cfgPath := fs.String("config", "", "Path to YAML configuration file")
	noUI := fs.Bool("no-ui", false, "Disable embedded HTTP dashboard/API")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	if *iface != "" {
		cfg.Capture.Interface = *iface
	}
	if cfg.Capture.Interface == "" {
		return fmt.Errorf("monitor requires --interface or capture.interface in config")
	}

	st, err := store.Open(cfg.Storage.Path)
	if err != nil {
		return err
	}
	defer st.Close()

	src, err := capture.OpenLive(capture.LiveOptions{
		Interface:   cfg.Capture.Interface,
		Snaplen:     int32(cfg.Capture.Snaplen),
		Promiscuous: cfg.Capture.Promiscuous,
		BPFFilter:   cfg.Capture.BPFFilter,
	})
	if err != nil {
		return err
	}
	defer src.Close()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	m := metrics.New()
	var apiSrv *api.Server
	var pipe *pipeline.Pipeline

	pipe = pipeline.New(cfg, src, st, m, logger, "live", false, func(kind string, payload any) {
		if apiSrv != nil {
			apiSrv.Broadcast(kind, payload)
		}
	})

	if !*noUI {
		webFS, _ := webembed.FS()
		apiSrv, err = api.NewServer(cfg, st, m, pipe, webFS, logger)
		if err != nil {
			return err
		}
		go runHTTPServer(ctx, cfg.Server.Bind, apiSrv.Handler(), logger)
	}

	logger.Info("starting passive live monitoring", "interface", cfg.Capture.Interface, "bind", cfg.Server.Bind, "ui", !*noUI)
	return pipe.Run(ctx)
}

func cmdAnalyze(args []string, logger *slog.Logger) error {
	fs := flag.NewFlagSet("analyze", flag.ContinueOnError)
	pcapPath := fs.String("pcap", "", "Path to PCAP or PCAPNG file (required)")
	cfgPath := fs.String("config", "", "Path to YAML configuration file")
	dbPath := fs.String("db", "", "SQLite output DB path (defaults to storage.offline_path)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *pcapPath == "" {
		return fmt.Errorf("analyze requires --pcap")
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	outDB := *dbPath
	if outDB == "" {
		outDB = cfg.Storage.OfflinePath
	}

	st, err := store.Open(outDB)
	if err != nil {
		return err
	}
	defer st.Close()

	src, err := capture.OpenPCAP(*pcapPath)
	if err != nil {
		return err
	}
	defer src.Close()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	m := metrics.New()
	pipe := pipeline.New(cfg, src, st, m, logger, "offline", true, nil)
	start := time.Now()
	if err := pipe.Run(ctx); err != nil {
		return err
	}
	elapsed := time.Since(start)
	stats, _ := st.Stats(ctx)
	snap := m.Snapshot()
	fmt.Printf("Offline analysis complete: %d packets parsed (%d parser errors) in %s\n", snap.PacketsParsed, snap.ParserErrors, elapsed.Round(time.Millisecond))
	fmt.Printf("Inventory: %d devices | Events: %d | Open incidents: %d | DB: %s\n", stats.DeviceCount, stats.EventCount, stats.OpenIncidents, outDB)
	return nil
}

func cmdServe(args []string, logger *slog.Logger) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	dbPath := fs.String("db", "", "Path to SQLite database")
	cfgPath := fs.String("config", "", "Path to YAML configuration file")
	bind := fs.String("bind", "", "Override server bind address (default 127.0.0.1:8080)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	if *bind != "" {
		cfg.Server.Bind = *bind
		if err := cfg.Validate(); err != nil {
			return err
		}
	}
	useDB := *dbPath
	if useDB == "" {
		useDB = cfg.Storage.Path
	}
	st, err := store.Open(useDB)
	if err != nil {
		return err
	}
	defer st.Close()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	m := metrics.New()
	sp := staticStatus{mode: "serve", running: false, warnings: []string{"Serve-only mode: live capture is not running."}}
	webFS, _ := webembed.FS()
	srv, err := api.NewServer(cfg, st, m, sp, webFS, logger)
	if err != nil {
		return err
	}
	logger.Info("serving dashboard and API", "bind", cfg.Server.Bind, "db", useDB)
	return runHTTPServer(ctx, cfg.Server.Bind, srv.Handler(), logger)
}

func cmdDemo(args []string, logger *slog.Logger) error {
	fs := flag.NewFlagSet("demo", flag.ContinueOnError)
	bind := fs.String("bind", "127.0.0.1:8080", "Bind address for demo dashboard")
	dir := fs.String("fixtures-dir", "./testdata/pcap", "Directory for synthetic PCAP fixtures")
	dbPath := fs.String("db", "./data/netsentinel-demo.db", "Separate demo SQLite database path")
	noServe := fs.Bool("no-serve", false, "Only replay fixtures and exit")
	if err := fs.Parse(args); err != nil {
		return err
	}

	fsSet, err := fixtures.GenerateAll(*dir)
	if err != nil {
		return err
	}
	logger.Info("generated synthetic fixtures", "dir", fsSet.Dir, "count", len(fsSet.Files))

	cfg := config.Default()
	cfg.Server.Bind = *bind
	cfg.Storage.OfflinePath = *dbPath
	cfg.Network.ExpectedCIDRs = []string{"192.0.2.0/24"}
	cfg.Network.TrustedGateways = []config.TrustedGateway{{IP: "192.0.2.1", MAC: "00:53:00:00:00:01"}}
	cfg.Network.TrustedDHCPServers = []string{"192.0.2.1"}
	cfg.Network.HAPairs = []config.HAPair{{IP: "192.0.2.254", MACs: []string{"00:00:5e:00:01:01", "02:00:5e:00:01:02"}}}
	enabled := true
	cfg.Rules.PortPattern.Enabled = &enabled
	if err := cfg.Validate(); err != nil {
		return err
	}

	_ = os.Remove(*dbPath)
	st, err := store.Open(*dbPath)
	if err != nil {
		return err
	}
	defer st.Close()

	demoPCAP := filepath.Join(*dir, "demo_scenario.pcap")
	src, err := capture.OpenPCAP(demoPCAP)
	if err != nil {
		return err
	}
	defer src.Close()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	m := metrics.New()
	pipe := pipeline.New(cfg, src, st, m, logger, "demo", true, nil)
	if err := pipe.Run(ctx); err != nil {
		return err
	}
	stats, _ := st.Stats(ctx)
	snap := m.Snapshot()
	logger.Info("demo replay complete", "packets_parsed", snap.PacketsParsed, "parser_errors", snap.ParserErrors, "devices", stats.DeviceCount, "events", stats.EventCount, "open_incidents", stats.OpenIncidents)

	if *noServe {
		return nil
	}

	sp := staticStatus{
		mode:    "offline-demo",
		running: false,
		warnings: []string{
			"OFFLINE/DEMO MODE: Displaying synthetic anonymized replay data, not live network capture.",
		},
	}
	webFS, _ := webembed.FS()
	srv, err := api.NewServer(cfg, st, m, sp, webFS, logger)
	if err != nil {
		return err
	}
	fmt.Printf("NetSentinel DEMO dashboard running at http://%s\n", cfg.Server.Bind)
	return runHTTPServer(ctx, cfg.Server.Bind, srv.Handler(), logger)
}

func cmdReport(args []string) error {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	format := fs.String("format", "json", "Output format: json or csv")
	dbPath := fs.String("db", "./data/netsentinel-demo.db", "Path to SQLite database")
	if err := fs.Parse(args); err != nil {
		return err
	}
	st, err := store.Open(*dbPath)
	if err != nil {
		return err
	}
	defer st.Close()
	ctx := context.Background()
	switch *format {
	case "json":
		return report.WriteJSON(ctx, os.Stdout, st)
	case "csv":
		return report.WriteCSV(ctx, os.Stdout, st)
	default:
		return fmt.Errorf("unsupported format %q (expected json or csv)", *format)
	}
}

func cmdGenFixtures(args []string) error {
	fs := flag.NewFlagSet("gen-fixtures", flag.ContinueOnError)
	dir := fs.String("dir", "./testdata/pcap", "Output directory for synthetic PCAP fixtures")
	if err := fs.Parse(args); err != nil {
		return err
	}
	fsSet, err := fixtures.GenerateAll(*dir)
	if err != nil {
		return err
	}
	fmt.Printf("Generated %d synthetic PCAP fixtures in %s\n", len(fsSet.Files), fsSet.Dir)
	return nil
}

func runHTTPServer(ctx context.Context, addr string, handler http.Handler, logger *slog.Logger) error {
	srv := &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      0, // SSE requires no fixed write timeout
		IdleTimeout:       60 * time.Second,
	}
	errCh := make(chan error, 1)
	go func() {
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		logger.Info("shutting down HTTP server")
		return srv.Shutdown(shutCtx)
	case err := <-errCh:
		return err
	}
}

type staticStatus struct {
	mode     string
	running  bool
	warnings []string
}

func (s staticStatus) Mode() string       { return s.mode }
func (s staticStatus) Running() bool      { return s.running }
func (s staticStatus) Warnings() []string { return s.warnings }
