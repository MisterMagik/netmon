// Package store: baza znanych urządzeń (JSON) i słownik producentów (OUI).
package store

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Status urządzenia w trybie kwarantanny (-quarantine). Poza tym trybem
// wszystkie urządzenia mają status "approved" i pole jest bez znaczenia.
const (
	StatusApproved = "approved"
	StatusPending  = "pending"
	StatusBlocked  = "blocked"
)

type Device struct {
	IP        string    `json:"ip"`
	Vendor    string    `json:"vendor"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	Online    bool      `json:"online"`
	Status    string    `json:"status"`
}

// Store nie jest bezpieczny wątkowo – synchronizuje go wywołujący.
type Store struct {
	path    string
	Devices map[string]*Device
	Dirty   bool
	Fresh   bool // true, gdy pliku bazy jeszcze nie było (=> baseline)
}

func Load(path string) (*Store, error) {
	s := &Store{path: path, Devices: map[string]*Device{}}
	data, err := os.ReadFile(path)
	switch {
	case os.IsNotExist(err):
		s.Fresh = true
	case err != nil:
		return nil, fmt.Errorf("odczyt db: %w", err)
	default:
		if err := json.Unmarshal(data, &s.Devices); err != nil {
			return nil, fmt.Errorf("uszkodzony plik db %s: %w", path, err)
		}
		// Pliki sprzed wprowadzenia Status (lub z pustym polem) = zatwierdzone,
		// żeby włączenie -quarantine nie odcięło od razu już znanych urządzeń.
		for _, d := range s.Devices {
			if d.Status == "" {
				d.Status = StatusApproved
			}
		}
	}
	return s, nil
}

// Save zapisuje atomowo, tylko jeśli były zmiany.
func (s *Store) Save() error {
	if !s.Dirty {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o750); err != nil {
		return err
	}
	data, _ := json.MarshalIndent(s.Devices, "", "  ")
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o640); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.path); err != nil {
		return err
	}
	s.Dirty = false
	return nil
}

// OUI wczytuje plik w formacie arp-scan (AABBCC<TAB>Vendor). Brak pliku = pusta mapa.
type OUI map[string]string

func LoadOUI(path string) OUI {
	out := OUI{}
	paths := []string{"/usr/share/arp-scan/ieee-oui.txt", "/etc/arp-scan/ieee-oui.txt"}
	if path != "" {
		paths = []string{path}
	}
	for _, p := range paths {
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := sc.Text()
			if len(line) < 8 || line[0] == '#' {
				continue
			}
			if parts := strings.SplitN(line, "\t", 2); len(parts) == 2 && len(parts[0]) == 6 {
				out[strings.ToUpper(parts[0])] = strings.TrimSpace(parts[1])
			}
		}
		f.Close()
		break
	}
	return out
}

func (o OUI) Vendor(mac net.HardwareAddr) string {
	if v, ok := o[strings.ToUpper(fmt.Sprintf("%02x%02x%02x", mac[0], mac[1], mac[2]))]; ok {
		return v
	}
	return "unknown"
}
