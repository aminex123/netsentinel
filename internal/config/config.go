package config

import (
	"bytes"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/aminex123/netsentinel/internal/model"
	"gopkg.in/yaml.v3"
)

type Config struct {
	Sensor       SensorConfig      `yaml:"sensor"`
	Capture      CaptureConfig     `yaml:"capture"`
	Network      NetworkConfig     `yaml:"network"`
	Privacy      PrivacyConfig     `yaml:"privacy"`
	Storage      StorageConfig     `yaml:"storage"`
	Server       ServerConfig      `yaml:"server"`
	Rules        RulesConfig       `yaml:"rules"`
	Correlation  CorrelationConfig `yaml:"correlation"`
	Suppressions []Suppression     `yaml:"suppressions"`
}

type SensorConfig struct {
	ID   string `yaml:"id"`
	Name string `yaml:"name"`
}

type CaptureConfig struct {
	Interface   string `yaml:"interface"`
	Snaplen     int    `yaml:"snaplen"`
	QueueSize   int    `yaml:"queue_size"`
	Promiscuous bool   `yaml:"promiscuous"`
	BPFFilter   string `yaml:"bpf_filter"`
}

type TrustedGateway struct {
	IP  string `yaml:"ip"`
	MAC string `yaml:"mac"`
}

type HAPair struct {
	IP   string   `yaml:"ip"`
	MACs []string `yaml:"macs"`
}

type NetworkConfig struct {
	ExpectedCIDRs      []string         `yaml:"expected_cidrs"`
	TrustedGateways    []TrustedGateway `yaml:"trusted_gateways"`
	TrustedDHCPServers []string         `yaml:"trusted_dhcp_servers"`
	HAPairs            []HAPair         `yaml:"ha_pairs"`
	AuthorizedScanners []string         `yaml:"authorized_scanners"`

	parsedCIDRs []netip.Prefix
	gatewayMap  map[string]string
	dhcpSet     map[string]struct{}
	haMap       map[string]map[string]struct{}
	scannerSet  map[string]struct{}
}

type PrivacyConfig struct {
	CollectDNSNames   bool `yaml:"collect_dns_names"`
	CollectHostnames  bool `yaml:"collect_hostnames"`
	RedactDNSInExport bool `yaml:"redact_dns_in_export"`
}

type StorageConfig struct {
	Path                string `yaml:"path"`
	OfflinePath         string `yaml:"offline_path"`
	EventRetentionDays  int    `yaml:"event_retention_days"`
	DeviceRetentionDays int    `yaml:"device_retention_days"`
	MaxDBSizeMB         int    `yaml:"max_db_size_mb"`
}

type ServerConfig struct {
	Bind           string   `yaml:"bind"`
	RequireAuth    bool     `yaml:"require_auth"`
	AllowedOrigins []string `yaml:"allowed_origins"`
	TokenFile      string   `yaml:"token_file"`
}

type RuleConfig struct {
	Enabled       *bool          `yaml:"enabled"`
	Threshold     int            `yaml:"threshold"`
	WindowSeconds int            `yaml:"window_seconds"`
	Severity      model.Severity `yaml:"severity"`
}

func (r RuleConfig) IsEnabled(defaultEnabled bool) bool {
	if r.Enabled == nil {
		return defaultEnabled
	}
	return *r.Enabled
}

type RulesConfig struct {
	ARPBindingChange    RuleConfig `yaml:"arp_binding_change"`
	GatewayMACChange    RuleConfig `yaml:"gateway_mac_change"`
	IPConflict          RuleConfig `yaml:"ip_conflict"`
	ARPRate             RuleConfig `yaml:"arp_rate"`
	ARPRetry            RuleConfig `yaml:"arp_retry"`
	UnexpectedSubnet    RuleConfig `yaml:"unexpected_subnet"`
	ARPMACMismatch      RuleConfig `yaml:"arp_mac_mismatch"`
	DHCPUntrustedServer RuleConfig `yaml:"dhcp_untrusted_server"`
	DHCPMultipleServers RuleConfig `yaml:"dhcp_multiple_servers"`
	NewDevice           RuleConfig `yaml:"new_device"`
	LocalMAC            RuleConfig `yaml:"local_mac"`
	PortPattern         RuleConfig `yaml:"port_pattern"`
	DNSConflict         RuleConfig `yaml:"dns_conflict"`
}

type CorrelationConfig struct {
	WindowSeconds      int `yaml:"window_seconds"`
	MaxEvidenceSamples int `yaml:"max_evidence_samples"`
}

type Suppression struct {
	RuleID    string    `yaml:"rule_id"`
	Subject   string    `yaml:"subject"`
	Reason    string    `yaml:"reason"`
	ExpiresAt time.Time `yaml:"expires_at"`
}

func boolPtr(v bool) *bool { return &v }

// Default returns safe, local-first default configuration.
// No example gateway MACs are trusted by default.
func Default() *Config {
	return &Config{
		Sensor: SensorConfig{
			ID:   "sensor-local",
			Name: "Local LAN Sensor",
		},
		Capture: CaptureConfig{
			Interface:   "",
			Snaplen:     512,
			QueueSize:   8192,
			Promiscuous: false,
			BPFFilter:   "",
		},
		Network: NetworkConfig{
			ExpectedCIDRs:      []string{},
			TrustedGateways:    []TrustedGateway{},
			TrustedDHCPServers: []string{},
			HAPairs:            []HAPair{},
			AuthorizedScanners: []string{},
		},
		Privacy: PrivacyConfig{
			CollectDNSNames:   false,
			CollectHostnames:  false,
			RedactDNSInExport: true,
		},
		Storage: StorageConfig{
			Path:                "./data/netsentinel.db",
			OfflinePath:         "./data/netsentinel-offline.db",
			EventRetentionDays:  7,
			DeviceRetentionDays: 30,
			MaxDBSizeMB:         512,
		},
		Server: ServerConfig{
			Bind:           "127.0.0.1:8080",
			RequireAuth:    true,
			AllowedOrigins: []string{},
			TokenFile:      "./data/api.token",
		},
		Rules: RulesConfig{
			ARPBindingChange:    RuleConfig{Enabled: boolPtr(true), WindowSeconds: 600, Severity: model.SeverityMedium},
			GatewayMACChange:    RuleConfig{Enabled: boolPtr(true), Severity: model.SeverityHigh},
			IPConflict:          RuleConfig{Enabled: boolPtr(true), Threshold: 2, WindowSeconds: 60, Severity: model.SeverityMedium},
			ARPRate:             RuleConfig{Enabled: boolPtr(true), Threshold: 100, WindowSeconds: 10, Severity: model.SeverityMedium},
			ARPRetry:            RuleConfig{Enabled: boolPtr(true), Threshold: 5, WindowSeconds: 30, Severity: model.SeverityLow},
			UnexpectedSubnet:    RuleConfig{Enabled: boolPtr(true), Severity: model.SeverityLow},
			ARPMACMismatch:      RuleConfig{Enabled: boolPtr(true), Severity: model.SeverityMedium},
			DHCPUntrustedServer: RuleConfig{Enabled: boolPtr(true), Severity: model.SeverityHigh},
			DHCPMultipleServers: RuleConfig{Enabled: boolPtr(true), WindowSeconds: 30, Severity: model.SeverityMedium},
			NewDevice:           RuleConfig{Enabled: boolPtr(true), Severity: model.SeverityInfo},
			LocalMAC:            RuleConfig{Enabled: boolPtr(true), Severity: model.SeverityInfo},
			PortPattern:         RuleConfig{Enabled: boolPtr(false), Threshold: 20, WindowSeconds: 60, Severity: model.SeverityMedium},
			DNSConflict:         RuleConfig{Enabled: boolPtr(false), WindowSeconds: 60, Severity: model.SeverityLow},
		},
		Correlation: CorrelationConfig{
			WindowSeconds:      120,
			MaxEvidenceSamples: 20,
		},
	}
}

// Load reads YAML from path strictly (rejects unknown keys) and validates it.
func Load(path string) (*Config, error) {
	cfg := Default()
	if path == "" {
		if err := cfg.Validate(); err != nil {
			return nil, err
		}
		return cfg, nil
	}

	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}
	if len(raw) > 1<<20 {
		return nil, fmt.Errorf("config file %q exceeds 1 MiB limit", path)
	}

	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(cfg); err != nil && err != io.EOF {
		return nil, fmt.Errorf("parse config %q: %w", path, err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid config %q: %w", path, err)
	}
	return cfg, nil
}

// Validate checks bounds, formats, and security defaults, and builds lookup indexes.
func (c *Config) Validate() error {
	if strings.TrimSpace(c.Sensor.ID) == "" {
		return fmt.Errorf("sensor.id must not be empty")
	}
	if c.Capture.Snaplen < 64 || c.Capture.Snaplen > 65535 {
		return fmt.Errorf("capture.snaplen must be between 64 and 65535, got %d", c.Capture.Snaplen)
	}
	if c.Capture.QueueSize < 16 || c.Capture.QueueSize > 131072 {
		return fmt.Errorf("capture.queue_size must be between 16 and 131072, got %d", c.Capture.QueueSize)
	}
	if c.Storage.EventRetentionDays < 1 || c.Storage.EventRetentionDays > 3650 {
		return fmt.Errorf("storage.event_retention_days must be between 1 and 3650")
	}
	if c.Storage.DeviceRetentionDays < 1 || c.Storage.DeviceRetentionDays > 3650 {
		return fmt.Errorf("storage.device_retention_days must be between 1 and 3650")
	}
	if c.Storage.MaxDBSizeMB < 10 || c.Storage.MaxDBSizeMB > 102400 {
		return fmt.Errorf("storage.max_db_size_mb must be between 10 and 102400")
	}
	if c.Correlation.WindowSeconds < 5 || c.Correlation.WindowSeconds > 3600 {
		return fmt.Errorf("correlation.window_seconds must be between 5 and 3600")
	}
	if c.Correlation.MaxEvidenceSamples < 1 || c.Correlation.MaxEvidenceSamples > 100 {
		return fmt.Errorf("correlation.max_evidence_samples must be between 1 and 100")
	}

	// Parse network CIDRs
	c.Network.parsedCIDRs = make([]netip.Prefix, 0, len(c.Network.ExpectedCIDRs))
	for _, s := range c.Network.ExpectedCIDRs {
		pfx, err := netip.ParsePrefix(strings.TrimSpace(s))
		if err != nil {
			return fmt.Errorf("network.expected_cidrs invalid entry %q: %w", s, err)
		}
		c.Network.parsedCIDRs = append(c.Network.parsedCIDRs, pfx.Masked())
	}

	// Trusted gateways
	c.Network.gatewayMap = make(map[string]string, len(c.Network.TrustedGateways))
	for i := range c.Network.TrustedGateways {
		ip, err := model.ParseNormalizeIP(c.Network.TrustedGateways[i].IP)
		if err != nil || !ip.Is4() {
			return fmt.Errorf("network.trusted_gateways[%d].ip must be valid IPv4", i)
		}
		mac, err := model.ParseNormalizeMAC(c.Network.TrustedGateways[i].MAC)
		if err != nil {
			return fmt.Errorf("network.trusted_gateways[%d].mac invalid: %w", i, err)
		}
		c.Network.TrustedGateways[i].IP = ip.String()
		c.Network.TrustedGateways[i].MAC = mac
		c.Network.gatewayMap[ip.String()] = mac
	}

	// Trusted DHCP servers
	c.Network.dhcpSet = make(map[string]struct{}, len(c.Network.TrustedDHCPServers))
	for i, s := range c.Network.TrustedDHCPServers {
		ip, err := model.ParseNormalizeIP(s)
		if err != nil || !ip.Is4() {
			return fmt.Errorf("network.trusted_dhcp_servers[%d] must be valid IPv4: %q", i, s)
		}
		c.Network.TrustedDHCPServers[i] = ip.String()
		c.Network.dhcpSet[ip.String()] = struct{}{}
	}

	// HA pairs
	c.Network.haMap = make(map[string]map[string]struct{}, len(c.Network.HAPairs))
	for i, hp := range c.Network.HAPairs {
		ip, err := model.ParseNormalizeIP(hp.IP)
		if err != nil || !ip.Is4() {
			return fmt.Errorf("network.ha_pairs[%d].ip must be valid IPv4", i)
		}
		set := make(map[string]struct{}, len(hp.MACs))
		for j, ms := range hp.MACs {
			mac, err := model.ParseNormalizeMAC(ms)
			if err != nil {
				return fmt.Errorf("network.ha_pairs[%d].macs[%d] invalid: %w", i, j, err)
			}
			set[mac] = struct{}{}
		}
		c.Network.haMap[ip.String()] = set
	}

	// Authorized scanners
	c.Network.scannerSet = make(map[string]struct{}, len(c.Network.AuthorizedScanners))
	for i, s := range c.Network.AuthorizedScanners {
		s = strings.TrimSpace(s)
		if ip, err := model.ParseNormalizeIP(s); err == nil {
			c.Network.scannerSet[ip.String()] = struct{}{}
			continue
		}
		if mac, err := model.ParseNormalizeMAC(s); err == nil {
			c.Network.scannerSet[mac] = struct{}{}
			continue
		}
		return fmt.Errorf("network.authorized_scanners[%d] must be IP or MAC: %q", i, s)
	}

	// Validate rule severities and positive thresholds/windows
	rules := map[string]RuleConfig{
		"arp_binding_change":    c.Rules.ARPBindingChange,
		"gateway_mac_change":    c.Rules.GatewayMACChange,
		"ip_conflict":           c.Rules.IPConflict,
		"arp_rate":              c.Rules.ARPRate,
		"arp_retry":             c.Rules.ARPRetry,
		"unexpected_subnet":     c.Rules.UnexpectedSubnet,
		"arp_mac_mismatch":      c.Rules.ARPMACMismatch,
		"dhcp_untrusted_server": c.Rules.DHCPUntrustedServer,
		"dhcp_multiple_servers": c.Rules.DHCPMultipleServers,
		"new_device":            c.Rules.NewDevice,
		"local_mac":             c.Rules.LocalMAC,
		"port_pattern":          c.Rules.PortPattern,
		"dns_conflict":          c.Rules.DNSConflict,
	}
	for name, r := range rules {
		if r.Severity != "" && !model.ValidSeverity(r.Severity) {
			return fmt.Errorf("rules.%s.severity invalid: %q", name, r.Severity)
		}
		if r.Threshold < 0 || r.Threshold > 1000000 {
			return fmt.Errorf("rules.%s.threshold out of range: %d", name, r.Threshold)
		}
		if r.WindowSeconds < 0 || r.WindowSeconds > 86400 {
			return fmt.Errorf("rules.%s.window_seconds out of range: %d", name, r.WindowSeconds)
		}
	}

	// Validate bind address and refuse unauthenticated non-loopback
	if err := validateBindAddress(c.Server.Bind, c.Server.RequireAuth); err != nil {
		return err
	}

	return nil
}

func validateBindAddress(bind string, requireAuth bool) error {
	if strings.TrimSpace(bind) == "" {
		return fmt.Errorf("server.bind must not be empty")
	}
	host := bind
	if idx := strings.LastIndex(bind, ":"); idx >= 0 {
		host = bind[:idx]
	}
	host = strings.Trim(host, "[]")
	if isLoopbackHost(host) {
		return nil
	}
	if !requireAuth {
		return fmt.Errorf("refusing insecure remote server.bind=%q with require_auth=false", bind)
	}
	return nil
}

func isLoopbackHost(host string) bool {
	if host == "localhost" || host == "127.0.0.1" || host == "::1" {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.IsLoopback()
}

// IsLoopbackBind reports whether the configured server bind is strictly loopback.
func (c *Config) IsLoopbackBind() bool {
	host := c.Server.Bind
	if idx := strings.LastIndex(host, ":"); idx >= 0 {
		host = host[:idx]
	}
	return isLoopbackHost(strings.Trim(host, "[]"))
}

// Helper lookups built during Validate.
func (c *Config) ExpectedPrefixes() []netip.Prefix { return c.Network.parsedCIDRs }

func (c *Config) IsExpectedIPv4(ipStr string) bool {
	if len(c.Network.parsedCIDRs) == 0 {
		return true
	}
	addr, err := netip.ParseAddr(ipStr)
	if err != nil || !addr.Is4() {
		return false
	}
	for _, pfx := range c.Network.parsedCIDRs {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

func (c *Config) TrustedGatewayMAC(ip string) (string, bool) {
	mac, ok := c.Network.gatewayMap[ip]
	return mac, ok
}

func (c *Config) HasTrustedDHCPServers() bool { return len(c.Network.dhcpSet) > 0 }

func (c *Config) IsTrustedDHCPServer(ip string) bool {
	_, ok := c.Network.dhcpSet[ip]
	return ok
}

func (c *Config) IsAuthorizedHA(ip, mac string) bool {
	set, ok := c.Network.haMap[ip]
	if !ok {
		return false
	}
	_, allowed := set[mac]
	return allowed
}

func (c *Config) IsAuthorizedScanner(ip, mac string) bool {
	if ip != "" {
		if _, ok := c.Network.scannerSet[ip]; ok {
			return true
		}
	}
	if mac != "" {
		if _, ok := c.Network.scannerSet[mac]; ok {
			return true
		}
	}
	return false
}

func (c *Config) IsSuppressed(ruleID, subject string, now time.Time) bool {
	for _, s := range c.Suppressions {
		if !s.ExpiresAt.IsZero() && now.After(s.ExpiresAt) {
			continue
		}
		if s.RuleID != "" && s.RuleID != ruleID {
			continue
		}
		if s.Subject != "" && s.Subject != subject {
			continue
		}
		return true
	}
	return false
}
