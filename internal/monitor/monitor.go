// Package monitor: skan aktywny + nasłuch pasywny ARP, wykrywanie nowych/zniknętych urządzeń.
package monitor

import (
	"bytes"
	"fmt"
	"net"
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
}

type Monitor struct {
	cfg      Config
	mu       sync.Mutex
	st       *store.Store
	baseline bool
	sc       arp.Scanner
	oui      store.OUI
	log      *logging.Logger
}

func New(cfg Config, st *store.Store, sc arp.Scanner, oui store.OUI, lg *logging.Logger) *Monitor {
	return &Monitor{cfg: cfg, st: st, sc: sc, oui: oui, log: lg, baseline: st.Fresh}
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

func (m *Monitor) observe(mac net.HardwareAddr, ip net.IP) {
	if !arp.ValidMAC(mac) || bytes.Equal(mac, m.cfg.Iface.HardwareAddr) || ip.IsUnspecified() {
		return
	}
	key, now := mac.String(), time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()

	d, ok := m.st.Devices[key]
	if !ok {
		status := store.StatusApproved
		if m.cfg.Quarantine && !m.baseline {
			status = store.StatusPending
		}
		d = &store.Device{IP: ip.String(), Vendor: m.oui.Vendor(mac), FirstSeen: now, LastSeen: now, Online: true, Status: status}
		m.st.Devices[key] = d
		m.st.Dirty = true
		if !m.baseline {
			extra := ""
			if arp.IsLocallyAdministered(mac) {
				extra = " note=locally-administered(random?)"
			}
			if status == store.StatusPending {
				extra += " status=pending(izolowane do decyzji)"
			}
			m.log.Warn("NEW DEVICE mac=%s ip=%s vendor=%q%s", key, d.IP, d.Vendor, extra)
		}
		return
	}
	if d.IP != ip.String() {
		if !m.baseline {
			m.log.Notice("IP CHANGE mac=%s %s -> %s", key, d.IP, ip)
		}
		d.IP = ip.String()
		m.st.Dirty = true
	}
	if !d.Online {
		d.Online = true
		m.st.Dirty = true
		if !m.baseline {
			m.log.Notice("DEVICE BACK mac=%s ip=%s", key, d.IP)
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
			m.log.Notice("DEVICE OFFLINE mac=%s ip=%s last_seen=%s", mac, d.IP, d.LastSeen.Format(time.RFC3339))
		}
	}
}

// Approve zatwierdza urządzenie: kończy izolację, jeśli trwała.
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
	m.mu.Unlock()
	m.log.Notice("DEVICE %s mac=%s ip=%s (decyzja ręczna)", label, mac, d.IP)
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
