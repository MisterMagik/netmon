package monitor

import (
	"net"
	"os"
	"path/filepath"
	"testing"

	"netmon/internal/arp"
	"netmon/internal/logging"
	"netmon/internal/store"
)

// stubScanner: fałszywy Scanner - nic nie robi, test wywołuje Observe() bezpośrednio,
// nie przez prawdziwy ARP. To właśnie dowodzi, że wykrywanie działa BEZ udziału ARP.
type stubScanner struct{}

func (stubScanner) Sweep([]net.IP, arp.Observer, <-chan struct{}) error        { return nil }
func (stubScanner) Listen(arp.Observer, <-chan struct{}, func(string, ...any)) {}
func (stubScanner) Close() error                                               { return nil }

func TestObserve_WykrywaBezARP(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "known_macs.json")

	// Plik bazy JUŻ istnieje (pusty obiekt) => Fresh=false => baseline=false,
	// więc nowe urządzenie NIE jest baseline'em i powinno dostać NEW DEVICE.
	if err := os.WriteFile(dbPath, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := store.Load(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if st.Fresh {
		t.Fatal("test wymaga baseline=false - plik bazy powinien być już 'znany'")
	}

	lg, err := logging.New("test", "", "")
	if err != nil {
		t.Fatal(err)
	}

	ifc := &net.Interface{Name: "test0", HardwareAddr: net.HardwareAddr{0, 0, 0, 0, 0, 1}}
	m := New(Config{Iface: ifc, OwnIP: net.ParseIP("192.168.1.2").To4()}, st, stubScanner{}, store.OUI{}, lg)

	mac, _ := net.ParseMAC("aa:bb:cc:dd:ee:ff")
	ip := net.ParseIP("192.168.1.50")

	// KLUCZOWE: wołamy Observe() bezpośrednio, symulując to, co robi sniffer dla
	// zwykłego ruchu TCP/UDP - żaden kod ARP nigdy się tu nie wykonuje.
	m.Observe(mac, ip)

	snap := m.Snapshot()
	d, ok := snap["aa:bb:cc:dd:ee:ff"]
	if !ok {
		t.Fatal("urządzenie NIE zostało wykryte przez Observe() bez ARP - błąd!")
	}
	if d.IP != "192.168.1.50" {
		t.Fatalf("IP = %q, chcę 192.168.1.50", d.IP)
	}
	t.Logf("OK: urządzenie %s (%s) wykryte metodą Observe() - bez jakiegokolwiek udziału kodu ARP", mac, d.IP)
}
