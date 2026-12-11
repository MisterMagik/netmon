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
	// Name to własna, czytelna nazwa urządzenia nadana przez użytkownika (np. "Laptop Ani").
	// Łączy adres MAC z nazwą - widoczna w dashboardzie, logach i raportach CSV.
	Name string `json:"name,omitempty"`

	// Liczniki ruchu (tylko metadane nagłówków: liczba i rozmiar ramek, bez treści
	// pakietów), uzupełniane przez pakiet sniffer gdy włączony jest -capture (Linux).
	// Odświeżane w pamięci na bieżąco; zapis na dysk dzieje się przy okazji innych
	// zdarzeń (żeby nie zapisywać pliku przy każdym pakiecie).
	Packets   uint64            `json:"packets,omitempty"`
	Bytes     uint64            `json:"bytes,omitempty"`
	Protocols map[string]uint64 `json:"protocols,omitempty"`
}

// Candidate to urządzenie, które DOPIERO CHCE dołączyć do sieci: nieznany MAC, który
// wysłał ARP probe (nadawca 0.0.0.0, typowe tuż przed uzyskaniem/sprawdzeniem adresu IP)
// i nie ma jeszcze wpisu w bazie. Żyje tylko w pamięci i wygasa po krótkim czasie.
type Candidate struct {
	Vendor    string    `json:"vendor"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	Probes    int       `json:"probes"`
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
	paths := []string{"/usr/share/arp-scan/ieee-oui.txt", "/etc/arp-scan/ieee-oui.txt", "/netmon/mac-vendors-formatted.txt"}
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

// NormMAC zamienia MAC zapisany dowolnie (AA-BB-.., aabb.ccdd.eeff, AABBCCDDEEFF) na
// postać kanoniczną aa:bb:cc:dd:ee:ff, taką jak klucze w bazie.
func NormMAC(s string) (string, error) {
	s = strings.TrimSpace(s)
	if len(s) == 12 && !strings.ContainsAny(s, ":-.") {
		s = fmt.Sprintf("%s:%s:%s:%s:%s:%s", s[0:2], s[2:4], s[4:6], s[6:8], s[8:10], s[10:12])
	}
	hw, err := net.ParseMAC(s)
	if err != nil || len(hw) != 6 {
		return "", fmt.Errorf("zły adres MAC %q", s)
	}
	return hw.String(), nil
}

// LoadNames wczytuje własne nazwy z pliku tekstowego/CSV: jedna para na linię,
// "MAC;nazwa" albo "MAC,nazwa" albo "MAC<TAB>nazwa". Puste linie i linie zaczynające się
// od '#' są pomijane, nagłówek "mac;name" też (linia z niepoprawnym MAC jest pomijana, a
// jej numer trafia do listy ostrzeżeń).
func LoadNames(path string) (map[string]string, []string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	out := map[string]string{}
	var warns []string
	sc := bufio.NewScanner(f)
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(strings.TrimPrefix(sc.Text(), "\ufeff"))
		if line == "" || line[0] == '#' {
			continue
		}
		i := strings.IndexAny(line, ";,\t")
		if i < 0 {
			warns = append(warns, fmt.Sprintf("%s:%d: brak separatora", path, n))
			continue
		}
		mac, err := NormMAC(line[:i])
		if err != nil {
			if n != 1 { // pierwsza linia może być nagłówkiem "mac;name"
				warns = append(warns, fmt.Sprintf("%s:%d: %v", path, n, err))
			}
			continue
		}
		if name := CleanName(line[i+1:]); name != "" {
			out[mac] = name
		}
	}
	return out, warns, sc.Err()
}

// CleanName przycina nazwę, usuwa znaki sterujące/cudzysłowy brzegowe i ogranicza długość.
func CleanName(s string) string {
	s = strings.TrimSpace(strings.Trim(strings.TrimSpace(s), `"`))
	r := []rune{}
	for _, c := range s {
		if c < 0x20 || c == 0x7f {
			continue
		}
		r = append(r, c)
		if len(r) >= 64 {
			break
		}
	}
	return strings.TrimSpace(string(r))
}
