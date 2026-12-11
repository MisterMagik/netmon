package api

import (
	"encoding/csv"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"netmon/internal/logging"
	"netmon/internal/monitor"
	"netmon/internal/store"
)

type fakeDev struct{ devs map[string]store.Device }

func (f *fakeDev) Snapshot() map[string]store.Device { return f.devs }
func (f *fakeDev) Approve(string) error              { return nil }
func (f *fakeDev) Block(string) error                { return nil }
func (f *fakeDev) Graph() []monitor.Node {
	return []monitor.Node{{MAC: "aa:bb:cc:dd:ee:ff", State: "online"}}
}
func (f *fakeDev) SetName(mac, name string) error {
	d, ok := f.devs[mac]
	if !ok {
		return http.ErrMissingFile
	}
	d.Name = name
	f.devs[mac] = d
	return nil
}

type fakeEv struct{ e []logging.Event }

func (f fakeEv) Recent(n int) []logging.Event { return f.e }

func serve(t *testing.T, d Devices, e Events) string {
	t.Helper()
	// Serve blokuje i słucha na realnym porcie - używamy httptest przez własny mux nie jest możliwe,
	// więc wybieramy wolny port i startujemy Serve w tle.
	ts := httptest.NewUnstartedServer(nil)
	addr := ts.Listener.Addr().String()
	ts.Listener.Close()
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	go Serve(addr, "tok", d, e, stop, func(string, ...any) {})
	for i := 0; i < 50; i++ {
		if r, err := http.Get("http://" + addr + "/healthz"); err == nil {
			r.Body.Close()
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	return "http://" + addr
}

func TestCSVAndName(t *testing.T) {
	mac := "aa:bb:cc:dd:ee:ff"
	d := &fakeDev{devs: map[string]store.Device{mac: {IP: "10.0.0.5", Vendor: "Acme; Inc", Name: "=HYPERLINK(1)", Online: true, Status: "approved", Packets: 3, Bytes: 100, Protocols: map[string]uint64{"UDP": 1, "TCP": 2}, FirstSeen: time.Now(), LastSeen: time.Now()}}}
	e := fakeEv{[]logging.Event{
		{Time: time.Now(), Level: "NOTICE", Kind: "DEVICE BACK", MAC: mac, IP: "10.0.0.5", Detail: "ip=10.0.0.5"},
		{Time: time.Now().Add(-time.Minute), Level: "INFO", Kind: "start", Detail: "x"},
	}}
	base := serve(t, d, e)

	if r, _ := http.Get(base + "/api/report/devices.csv"); r.StatusCode != 401 {
		t.Fatalf("bez tokenu: %d", r.StatusCode)
	}
	r, err := http.Get(base + "/api/report/devices.csv?token=tok")
	if err != nil || r.StatusCode != 200 {
		t.Fatalf("%v %v", err, r)
	}
	if !strings.HasPrefix(r.Header.Get("Content-Disposition"), "attachment") {
		t.Error("brak Content-Disposition")
	}
	raw := new(strings.Builder)
	buf := make([]byte, 4096)
	for {
		n, err := r.Body.Read(buf)
		raw.Write(buf[:n])
		if err != nil {
			break
		}
	}
	body := raw.String()
	if !strings.HasPrefix(body, "\xef\xbb\xbf") {
		t.Error("brak BOM")
	}
	cr := csv.NewReader(strings.NewReader(strings.TrimPrefix(body, "\xef\xbb\xbf")))
	cr.Comma = ';'
	rows, err := cr.ReadAll()
	if err != nil || len(rows) != 2 {
		t.Fatalf("rows=%v err=%v", rows, err)
	}
	if rows[1][1] != "'=HYPERLINK(1)" {
		t.Errorf("CSV injection niezablokowany: %q", rows[1][1])
	}
	if rows[1][3] != "Acme; Inc" || rows[1][10] != "TCP=2 UDP=1" {
		t.Errorf("wiersz: %v", rows[1])
	}

	// rename
	req, _ := http.NewRequest("POST", base+"/api/devices/AABBCCDDEEFF/name?token=tok", strings.NewReader(`{"name":"Laptop"}`))
	if r, err := http.DefaultClient.Do(req); err != nil || r.StatusCode != 200 {
		t.Fatalf("rename: %v %v", err, r)
	}
	if d.devs[mac].Name != "Laptop" {
		t.Errorf("nazwa nie zapisana: %q", d.devs[mac].Name)
	}
	req, _ = http.NewRequest("POST", base+"/api/devices/aa:aa:aa:aa:aa:aa/name?token=tok", strings.NewReader(`{"name":"x"}`))
	if r, _ := http.DefaultClient.Do(req); r.StatusCode != 404 {
		t.Errorf("nieznany mac: %d", r.StatusCode)
	}

	// events csv: filtr po mac, nazwa dołączona z bazy
	r, _ = http.Get(base + "/api/report/events.csv?token=tok&mac=" + mac + "&sep=,")
	b := new(strings.Builder)
	for {
		n, err := r.Body.Read(buf)
		b.Write(buf[:n])
		if err != nil {
			break
		}
	}
	lines := strings.Split(strings.TrimSpace(strings.TrimPrefix(b.String(), "\xef\xbb\xbf")), "\n")
	if len(lines) != 2 || !strings.Contains(lines[1], "DEVICE BACK") || !strings.Contains(lines[1], "Laptop") {
		t.Errorf("events.csv: %q", lines)
	}
}
