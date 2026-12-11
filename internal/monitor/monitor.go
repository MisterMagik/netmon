// Package monitor: skan aktywny + nasłuch pasywny ARP, wykrywanie nowych/zniknętych urządzeń.
package monitor

import (
	"bytes"
	"fmt"
	"net"
	"sort"
	"sync"
	"time"

	"netmon/internal/arp"
	"netmon/internal/logging"
	"netmon/internal/store"
)

type Config struct {
	Iface        *net.Interface
	OwnIP        net.IP
	Mask         net.IPMask
	Interval     time.Duration
	OfflineAfter time.Duration // 0 = wyłączone
	Quarantine   bool          // nowe urządzenia (poza baseline) dostają status "pending"
	Gateway      net.IP        // opcjonalnie: adres bramy (środek grafu); nil = nieznany
}

// CandidateTTL: jak długo nieznany MAC po ostatnim ARP probe uchodzi za "chcący się przyłączyć".
const CandidateTTL = 3 * time.Minute

type Monitor struct {
	cfg      Config
	mu       sync.Mutex
	st       *store.Store
	baseline bool
	sc       arp.Scanner
	oui      store.OUI
	log      *logging.Logger
	names    map[string]string           // nazwy zasilane z pliku (-names), MAC -> nazwa
	cands    map[string]*store.Candidate // nieznane MAC-i, które wysłały ARP probe
}

func New(cfg Config, st *store.Store, sc arp.Scanner, oui store.OUI, lg *logging.Logger) *Monitor {
	return &Monitor{cfg: cfg, st: st, sc: sc, oui: oui, log: lg, baseline: st.Fresh,
		names: map[string]string{}, cands: map[string]*store.Candidate{}}
}

// SeedNames wczytuje nazwy z pliku (-names). Nazwa z pliku trafia do urządzenia, które
// jeszcze nie ma nazwy (ręczna zmiana w dashboardzie ma pierwszeństwo); dla urządzeń
// wykrytych później nazwa jest nadawana w momencie wykrycia.
func (m *Monitor) SeedNames(names map[string]string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for mac, n := range names {
		m.names[mac] = n
		if d, ok := m.st.Devices[mac]; ok && d.Name == "" {
			d.Name = n
			m.st.Dirty = true
		}
	}
}

// SetName nadaje (lub czyści, gdy pusta) własną nazwę urządzeniu o danym MAC-u.
func (m *Monitor) SetName(mac, name string) error {
	name = store.CleanName(name)
	m.mu.Lock()
	d, ok := m.st.Devices[mac]
	if !ok {
		m.mu.Unlock()
		return fmt.Errorf("nieznany mac %q", mac)
	}
	d.Name = name
	m.st.Dirty = true
	ip := d.IP
	m.mu.Unlock()
	m.log.Notice("DEVICE RENAMED mac=%s ip=%s name=%q", mac, ip, name)
	m.save()
	return nil
}

// nameSuffix zwraca ` name="..."` do dopisania w logach (pusty, gdy brak nazwy).
func nameSuffix(d *store.Device) string {
	if d == nil || d.Name == "" {
		return ""
	}
	return fmt.Sprintf(" name=%q", d.Name)
}

// Candidates zwraca (kopię) nieznanych MAC-ów, które w ostatnich CandidateTTL wysłały
// ARP probe i nie są jeszcze w bazie.
func (m *Monitor) Candidates() map[string]store.Candidate {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	out := map[string]store.Candidate{}
	for k, c := range m.cands {
		if _, known := m.st.Devices[k]; known || now.Sub(c.LastSeen) > CandidateTTL {
			delete(m.cands, k)
			continue
		}
		out[k] = *c
	}
	return out
}

// Node to jeden punkt grafu sieci.
type Node struct {
	MAC    string `json:"mac"`
	Name   string `json:"name,omitempty"`
	IP     string `json:"ip,omitempty"`
	Vendor string `json:"vendor,omitempty"`
	// State: online | offline | joining (chce się przyłączyć: kandydat lub status pending) | blocked
	State   string    `json:"state"`
	Gateway bool      `json:"gateway,omitempty"`
	Self    bool      `json:"self,omitempty"` // maszyna, na której działa netmon
	Seen    time.Time `json:"last_seen"`
}

// Graph zwraca węzły grafu: urządzenia online/offline, oczekujące (pending), zablokowane
// oraz kandydatów (ARP probe od nieznanego MAC-a), a także samą maszynę netmon.
func (m *Monitor) Graph() []Node {
	cands := m.Candidates() // przed blokadą: sam bierze muteks
	m.mu.Lock()
	defer m.mu.Unlock()
	gw := ""
	if m.cfg.Gateway != nil {
		gw = m.cfg.Gateway.String()
	}
	out := make([]Node, 0, len(m.st.Devices)+len(cands)+1)
	if m.cfg.Iface != nil {
		out = append(out, Node{MAC: m.cfg.Iface.HardwareAddr.String(), Name: "netmon", IP: m.cfg.OwnIP.String(), State: "online", Self: true, Seen: time.Now()})
	}
	for mac, d := range m.st.Devices {
		st := "offline"
		switch {
		case d.Status == store.StatusBlocked:
			st = "blocked"
		case d.Status == store.StatusPending:
			st = "joining"
		case d.Online:
			st = "online"
		}
		out = append(out, Node{MAC: mac, Name: d.Name, IP: d.IP, Vendor: d.Vendor, State: st, Gateway: gw != "" && d.IP == gw, Seen: d.LastSeen})
	}
	for mac, c := range cands {
		out = append(out, Node{MAC: mac, Name: m.names[mac], Vendor: c.Vendor, State: "joining", Seen: c.LastSeen})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].MAC < out[j].MAC })
	return out
}

// Snapshot zwraca kopię stanu urządzeń (bezpieczną wątkowo, dla API).
func (m *Monitor) Snapshot() map[string]store.Device {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]store.Device, len(m.st.Devices))
	for k, d := range m.st.Devices {
		out[k] = *d
	}
	return out
}

// Observe uruchamia dokładnie tę samą logikę wykrywania co zwykły nasłuch ARP, ale dla
// pary MAC/IP pozyskanej z DOWOLNEGO ruchu (np. z pakietu sniffer przy -capture: DHCP,
// mDNS, zwykły ruch IP). Dzięki temu urządzenie zostanie wykryte nawet, gdyby z jakiegoś
// powodu nie wysłało żadnej ramki ARP - w praktyce każdy stos IP prędzej czy później i tak
// wysyła ARP (żeby dotrzeć do bramy), ale to zabezpieczenie na wypadek odstępstw.
func (m *Monitor) Observe(mac net.HardwareAddr, ip net.IP) { m.observe(mac, ip) }

func (m *Monitor) observe(mac net.HardwareAddr, ip net.IP) {
	if !arp.ValidMAC(mac) || bytes.Equal(mac, m.cfg.Iface.HardwareAddr) {
		return
	}
	key, now := mac.String(), time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	if ip.IsUnspecified() {
		// ARP probe (nadawca 0.0.0.0): urządzenie dopiero sprawdza adres przed dołączeniem.
		// Znanego MAC-a nie ruszamy; nieznany zapamiętujemy jako kandydata do grafu.
		if _, known := m.st.Devices[key]; !known {
			c, ok := m.cands[key]
			if !ok && len(m.cands) >= 256 { // ochrona pamięci przed zalewem losowych MAC-ów
				return
			}
			if !ok {
				c = &store.Candidate{Vendor: m.oui.Vendor(mac), FirstSeen: now}
				m.cands[key] = c
				if !m.baseline {
					m.log.Notice("JOIN ATTEMPT mac=%s vendor=%q%s", key, c.Vendor, nameSuffix(&store.Device{Name: m.names[key]}))
				}
			}
			c.LastSeen = now
			c.Probes++
		}
		return
	}

	d, ok := m.st.Devices[key]
	if !ok {
		status := store.StatusApproved
		if m.cfg.Quarantine && !m.baseline {
			status = store.StatusPending
		}
		d = &store.Device{IP: ip.String(), Vendor: m.oui.Vendor(mac), FirstSeen: now, LastSeen: now, Online: true, Status: status, Name: m.names[key]}
		m.st.Devices[key] = d
		delete(m.cands, key) // był kandydatem - teraz jest pełnoprawnym urządzeniem
		m.st.Dirty = true
		if !m.baseline {
			extra := ""
			if arp.IsLocallyAdministered(mac) {
				extra = " note=locally-administered(random?)"
			}
			if status == store.StatusPending {
				extra += " status=pending(izolowane do decyzji)"
			}
			m.log.Warn("NEW DEVICE mac=%s ip=%s vendor=%q%s%s", key, d.IP, d.Vendor, nameSuffix(d), extra)
		}
		return
	}
	if d.IP != ip.String() {
		if !m.baseline {
			m.log.Notice("IP CHANGE mac=%s %s -> %s%s", key, d.IP, ip, nameSuffix(d))
		}
		d.IP = ip.String()
		m.st.Dirty = true
	}
	if !d.Online {
		d.Online = true
		m.st.Dirty = true
		if !m.baseline {
			m.log.Notice("DEVICE BACK mac=%s ip=%s%s", key, d.IP, nameSuffix(d))
		}
	}
	d.LastSeen = now
}

func (m *Monitor) checkOffline() {
	if m.cfg.OfflineAfter <= 0 {
		return
	}
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	for mac, d := range m.st.Devices {
		if d.Online && now.Sub(d.LastSeen) > m.cfg.OfflineAfter {
			d.Online = false
			m.st.Dirty = true
			m.log.Notice("DEVICE OFFLINE mac=%s ip=%s last_seen=%s%s", mac, d.IP, d.LastSeen.Format(time.RFC3339), nameSuffix(d))
		}
	}
}

// Approve zatwierdza urządzenie: kończy izolację, jeśli trwała.
// RecordTraffic zlicza jedną ramkę (rozmiar + protokół) dla znanego urządzenia. Ramki od
// nieznanych MAC-ów (np. innych sieci widoczne tylko przelotnie) są pomijane - urządzenie
// musi najpierw zostać wykryte zwykłym skanem/nasłuchem ARP. Celowo NIE ustawia Dirty przy
// każdym wywołaniu (zapis na dysk przy każdym pakiecie zabiłby wydajność); liczniki trafiają
// na dysk przy okazji najbliższego innego zdarzenia (nowe urządzenie, zmiana statusu itd.).
func (m *Monitor) RecordTraffic(macStr string, bytes int, proto string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.st.Devices[macStr]
	if !ok {
		return
	}
	d.Packets++
	d.Bytes += uint64(bytes)
	if proto != "" {
		if d.Protocols == nil {
			d.Protocols = map[string]uint64{}
		}
		d.Protocols[proto]++
	}
}

func (m *Monitor) Approve(mac string) error {
	return m.setStatus(mac, store.StatusApproved, "APPROVED")
}

// Block izoluje urządzenie na stałe (do czasu kolejnej decyzji).
func (m *Monitor) Block(mac string) error { return m.setStatus(mac, store.StatusBlocked, "BLOCKED") }

func (m *Monitor) setStatus(mac, status, label string) error {
	m.mu.Lock()
	d, ok := m.st.Devices[mac]
	if !ok {
		m.mu.Unlock()
		return fmt.Errorf("nieznany mac %q", mac)
	}
	d.Status = status
	m.st.Dirty = true
	ip, name := d.IP, nameSuffix(d)
	m.mu.Unlock()
	m.log.Notice("DEVICE %s mac=%s ip=%s%s (decyzja ręczna)", label, mac, ip, name)
	m.save()
	return nil
}

func (m *Monitor) save() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.st.Save(); err != nil {
		m.log.Err("zapis db: %v", err)
	}
}

// sweep aktywnie sprawdza hosty; wyniki trafiają do observe.
func (m *Monitor) sweep(hosts []net.IP, stop <-chan struct{}) {
	if err := m.sc.Sweep(hosts, m.observe, stop); err != nil {
		m.log.Err("%v", err)
	}
}

func (m *Monitor) finish(wg *sync.WaitGroup) {
	wg.Wait()
	m.mu.Lock()
	incomplete := m.baseline // niepełny baseline nie może trafić na dysk
	m.mu.Unlock()
	if !incomplete {
		m.save()
	}
	m.log.Info("stop")
}

// Run blokuje do zamknięcia kanału stop.
func (m *Monitor) Run(stop <-chan struct{}) {
	hosts := arp.HostList(m.cfg.OwnIP, m.cfg.Mask)
	m.log.Info("start: iface=%s mac=%s ip=%s hosts=%d interval=%s known=%d baseline=%v",
		m.cfg.Iface.Name, m.cfg.Iface.HardwareAddr, m.cfg.OwnIP, len(hosts), m.cfg.Interval, len(m.st.Devices), m.baseline)

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		m.sc.Listen(m.observe, stop, m.log.Err)
	}()

	for {
		m.sweep(hosts, stop)
		select {
		case <-stop:
			m.finish(&wg)
			return
		default:
		}

		m.mu.Lock()
		if m.baseline {
			m.baseline = false
			m.st.Dirty = true
			m.log.Info("baseline zapisany: %d urządzeń", len(m.st.Devices))
		}
		m.mu.Unlock()
		m.checkOffline()
		m.save()

		select {
		case <-stop:
			m.finish(&wg)
			return
		case <-time.After(m.cfg.Interval):
		}
	}
}
