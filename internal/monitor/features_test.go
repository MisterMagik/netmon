package monitor

import (
	"net"
	"testing"

	"netmon/internal/logging"
	"netmon/internal/store"
)

func newTestMonitor(t *testing.T, quarantine bool) *Monitor {
	t.Helper()
	st := &store.Store{Devices: map[string]*store.Device{}} // Fresh=false => nie baseline
	lg, _ := logging.New("test", "", "")
	ifc := &net.Interface{Name: "t0", HardwareAddr: net.HardwareAddr{0, 0, 0, 0, 0, 1}}
	return New(Config{Iface: ifc, OwnIP: net.IPv4(192, 168, 1, 2).To4(), Quarantine: quarantine, Gateway: net.IPv4(192, 168, 1, 1)}, st, stubScanner{}, store.OUI{}, lg)
}

func hw(s string) net.HardwareAddr { m, _ := net.ParseMAC(s); return m }

func states(m *Monitor) map[string]Node {
	out := map[string]Node{}
	for _, n := range m.Graph() {
		out[n.MAC] = n
	}
	return out
}

func TestProbeBecomesCandidateThenDevice(t *testing.T) {
	m := newTestMonitor(t, false)
	mac := hw("aa:bb:cc:00:00:01")
	m.observe(mac, net.IPv4zero) // ARP probe od nieznanego MAC-a
	if _, ok := m.Snapshot()[mac.String()]; ok {
		t.Fatal("probe nie powinien tworzyć urządzenia")
	}
	if n := states(m)[mac.String()]; n.State != "joining" {
		t.Fatalf("kandydat: state=%q, chcę joining", n.State)
	}
	m.observe(mac, net.IPv4(192, 168, 1, 50)) // dostał IP
	n := states(m)[mac.String()]
	if n.State != "online" || n.IP != "192.168.1.50" {
		t.Fatalf("po uzyskaniu IP: %+v", n)
	}
	if len(m.Candidates()) != 0 {
		t.Fatal("kandydat powinien zniknąć po wykryciu urządzenia")
	}
}

func TestGraphStatesAndGateway(t *testing.T) {
	m := newTestMonitor(t, true)
	gw, on, pend := hw("aa:00:00:00:00:01"), hw("aa:00:00:00:00:02"), hw("aa:00:00:00:00:03")
	m.observe(gw, net.IPv4(192, 168, 1, 1))
	m.observe(on, net.IPv4(192, 168, 1, 10))
	m.observe(pend, net.IPv4(192, 168, 1, 11)) // quarantine + !baseline => pending
	m.st.Devices["aa:00:00:00:00:02"].Status = store.StatusApproved
	off := hw("aa:00:00:00:00:04")
	m.observe(off, net.IPv4(192, 168, 1, 12))
	m.st.Devices[off.String()].Online = false
	m.st.Devices[off.String()].Status = store.StatusApproved
	m.Block(on.String()) // zablokowany

	g := states(m)
	// brama wykryta po baseline w trybie quarantine też jest pending => "joining"
	want := map[string]string{gw.String(): "joining", on.String(): "blocked", pend.String(): "joining", off.String(): "offline", "00:00:00:00:00:01": "online"}
	for mac, st := range want {
		if g[mac].State != st {
			t.Errorf("%s: state=%q, chcę %q", mac, g[mac].State, st)
		}
	}
	if !g[gw.String()].Gateway {
		t.Error("urządzenie z IP bramy powinno mieć gateway=true")
	}
	if !g["00:00:00:00:00:01"].Self {
		t.Error("brak węzła self")
	}
}

func TestNames(t *testing.T) {
	m := newTestMonitor(t, false)
	known, later := hw("aa:00:00:00:01:01"), hw("aa:00:00:00:01:02")
	m.observe(known, net.IPv4(192, 168, 1, 20))
	m.SeedNames(map[string]string{known.String(): "Laptop Ani", later.String(): "TV salon"})
	if got := m.Snapshot()[known.String()].Name; got != "Laptop Ani" {
		t.Fatalf("seed dla istniejącego: %q", got)
	}
	m.observe(later, net.IPv4(192, 168, 1, 21))
	if got := m.Snapshot()[later.String()].Name; got != "TV salon" {
		t.Fatalf("seed dla późniejszego: %q", got)
	}
	if err := m.SetName(known.String(), "  Telefon \x07Ani "); err != nil {
		t.Fatal(err)
	}
	if got := m.Snapshot()[known.String()].Name; got != "Telefon Ani" {
		t.Fatalf("SetName: %q", got)
	}
	m.SeedNames(map[string]string{known.String(): "z pliku"}) // nie nadpisuje ręcznej nazwy
	if got := m.Snapshot()[known.String()].Name; got != "Telefon Ani" {
		t.Fatalf("seed nadpisał ręczną nazwę: %q", got)
	}
	if err := m.SetName("aa:aa:aa:aa:aa:aa", "x"); err == nil {
		t.Fatal("oczekiwano błędu dla nieznanego MAC")
	}
}
