package inventory

import (
	"bufio"
	"os"
	"strings"
)

// OUIDB performs optional local vendor lookups using longest-prefix match
// on normalized uppercase hex nibbles. No external network calls are made.
type OUIDB struct {
	prefixes map[string]string
	lengths  []int // descending unique prefix lengths (in hex chars)
}

func NewOUIDB() *OUIDB {
	// Minimal built-in documentation/standard virtual prefixes only.
	// Users can load a local IEEE/Wireshark manuf file via LoadFile.
	db := &OUIDB{
		prefixes: map[string]string{
			"00005E": "ICANN/IANA (VRRP/Multicast)",
			"005300": "RFC 7042 Documentation",
			"02005E": "RFC 7042 Documentation (Local)",
		},
	}
	db.rebuildLengths()
	return db
}

// LoadFile reads a local tab- or whitespace-separated OUI table (e.g., "00:11:22\tVendor Name").
func (db *OUIDB) LoadFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		rawPfx := strings.ToUpper(fields[0])
		rawPfx = strings.Split(rawPfx, "/")[0]
		rawPfx = strings.ReplaceAll(rawPfx, ":", "")
		rawPfx = strings.ReplaceAll(rawPfx, "-", "")
		rawPfx = strings.ReplaceAll(rawPfx, ".", "")
		if len(rawPfx) < 6 {
			continue
		}
		vendor := strings.Join(fields[1:], " ")
		if len(vendor) > 64 {
			vendor = vendor[:64]
		}
		db.prefixes[rawPfx] = vendor
	}
	db.rebuildLengths()
	return sc.Err()
}

func (db *OUIDB) rebuildLengths() {
	seen := map[int]struct{}{}
	lengths := make([]int, 0, 4)
	for k := range db.prefixes {
		if _, ok := seen[len(k)]; !ok {
			seen[len(k)] = struct{}{}
			lengths = append(lengths, len(k))
		}
	}
	// Simple descending insertion sort (tiny slice)
	for i := 1; i < len(lengths); i++ {
		j := i
		for j > 0 && lengths[j] > lengths[j-1] {
			lengths[j], lengths[j-1] = lengths[j-1], lengths[j]
			j--
		}
	}
	db.lengths = lengths
}

// Lookup returns the vendor name for a MAC address using longest-prefix match,
// or empty string if unknown.
func (db *OUIDB) Lookup(mac string) string {
	if db == nil {
		return ""
	}
	hex := strings.ToUpper(strings.ReplaceAll(strings.ReplaceAll(mac, ":", ""), "-", ""))
	for _, l := range db.lengths {
		if len(hex) >= l {
			if v, ok := db.prefixes[hex[:l]]; ok {
				return v
			}
		}
	}
	return ""
}
