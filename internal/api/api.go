// Package api: REST API (JSON) + dashboard (embed). Tylko biblioteka standardowa.
package api

import (
	"context"
	"crypto/subtle"
	_ "embed"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"netmon/internal/logging"
	"netmon/internal/monitor"
	"netmon/internal/store"
)

//go:embed index.html
var indexHTML []byte

type Devices interface {
	Snapshot() map[string]store.Device
	Approve(mac string) error
	Block(mac string) error
	SetName(mac, name string) error
	Graph() []monitor.Node
}
type Events interface{ Recent(n int) []logging.Event }

type deviceJSON struct {
	MAC string `json:"mac"`
	store.Device
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(v)
}

// auth: pusty token = brak uwierzytelniania (domyślnie serwer słucha tylko na 127.0.0.1).
func auth(token string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if token != "" {
			got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			if got == "" {
				got = r.URL.Query().Get("token")
			}
			if subtle.ConstantTimeCompare([]byte(got), []byte(token)) != 1 {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
		}
		next(w, r)
	}
}

// Serve blokuje do zamknięcia stop.
func Serve(addr, token string, d Devices, ev Events, stop <-chan struct{}, logf func(string, ...any)) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(indexHTML)
	})
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, map[string]string{"status": "ok"}) })

	mux.HandleFunc("/api/devices", auth(token, func(w http.ResponseWriter, r *http.Request) {
		out := []deviceJSON{}
		for mac, dev := range d.Snapshot() {
			out = append(out, deviceJSON{mac, dev})
		}
		sort.Slice(out, func(i, j int) bool { return out[i].LastSeen.After(out[j].LastSeen) })
		writeJSON(w, out)
	}))

	mux.HandleFunc("/api/stats", auth(token, func(w http.ResponseWriter, r *http.Request) {
		s := map[string]int{"total": 0, "online": 0, "offline": 0, "new_24h": 0}
		for _, dev := range d.Snapshot() {
			s["total"]++
			if dev.Online {
				s["online"]++
			} else {
				s["offline"]++
			}
			if time.Since(dev.FirstSeen) < 24*time.Hour {
				s["new_24h"]++
			}
		}
		writeJSON(w, s)
	}))

	mux.HandleFunc("/api/events", auth(token, func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		if n <= 0 || n > 2000 {
			n = 100
		}
		writeJSON(w, ev.Recent(n))
	}))

	// Graf: urządzenia online/offline/zablokowane oraz te, które chcą się przyłączyć.
	mux.HandleFunc("/api/graph", auth(token, func(w http.ResponseWriter, r *http.Request) {
		nodes := d.Graph()
		if nodes == nil {
			nodes = []monitor.Node{}
		}
		writeJSON(w, map[string]any{"nodes": nodes})
	}))

	// Własna nazwa dla MAC-a: POST /api/devices/{mac}/name, ciało JSON {"name":"Laptop Ani"}
	// (pusta nazwa = usunięcie).
	mux.HandleFunc("POST /api/devices/{mac}/name", auth(token, func(w http.ResponseWriter, r *http.Request) {
		mac, err := store.NormMAC(r.PathValue("mac"))
		if err != nil {
			http.Error(w, "zły adres MAC", http.StatusBadRequest)
			return
		}
		var body struct {
			Name string `json:"name"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
			http.Error(w, "oczekiwano JSON {\"name\": \"...\"}", http.StatusBadRequest)
			return
		}
		if err := d.SetName(mac, body.Name); err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		writeJSON(w, map[string]string{"mac": mac, "name": store.CleanName(body.Name)})
	}))

	// Raporty CSV (separator ';' i BOM UTF-8, żeby polski Excel otworzył plik od razu;
	// ?sep=, zmienia separator na przecinek).
	mux.HandleFunc("/api/report/devices.csv", auth(token, func(w http.ResponseWriter, r *http.Request) {
		cw := csvStart(w, r, "netmon-urzadzenia")
		_ = cw.Write([]string{"mac", "nazwa", "ip", "producent", "status", "online", "pierwszy_raz", "ostatnio", "pakiety", "bajty", "protokoly"})
		snap := d.Snapshot()
		macs := make([]string, 0, len(snap))
		for m := range snap {
			macs = append(macs, m)
		}
		sort.Strings(macs)
		for _, mac := range macs {
			dev := snap[mac]
			online := "nie"
			if dev.Online {
				online = "tak"
			}
			_ = cw.Write([]string{mac, safe(dev.Name), dev.IP, safe(dev.Vendor), dev.Status, online,
				dev.FirstSeen.Format(time.RFC3339), dev.LastSeen.Format(time.RFC3339),
				strconv.FormatUint(dev.Packets, 10), strconv.FormatUint(dev.Bytes, 10), protoString(dev.Protocols)})
		}
		cw.Flush()
	}))

	// Zdarzenia (pamięć: ostatnie ~2000). ?mac=AA:.. zawęża do jednego urządzenia.
	mux.HandleFunc("/api/report/events.csv", auth(token, func(w http.ResponseWriter, r *http.Request) {
		only := ""
		if q := r.URL.Query().Get("mac"); q != "" {
			m, err := store.NormMAC(q)
			if err != nil {
				http.Error(w, "zły adres MAC", http.StatusBadRequest)
				return
			}
			only = m
		}
		name := "netmon-zdarzenia"
		if only != "" {
			name += "-" + strings.ReplaceAll(only, ":", "")
		}
		cw := csvStart(w, r, name)
		_ = cw.Write([]string{"czas", "poziom", "rodzaj", "mac", "nazwa", "ip", "szczegoly"})
		snap := d.Snapshot()
		evs := ev.Recent(10000)
		for i := len(evs) - 1; i >= 0; i-- { // chronologicznie, najstarsze pierwsze
			e := evs[i]
			if only != "" && e.MAC != only {
				continue
			}
			_ = cw.Write([]string{e.Time.Format(time.RFC3339), e.Level, safe(e.Kind), e.MAC, safe(snap[e.MAC].Name), e.IP, safe(e.Detail)})
		}
		cw.Flush()
	}))

	decide := func(do func(string) error) http.HandlerFunc {
		return auth(token, func(w http.ResponseWriter, r *http.Request) {
			mac := r.PathValue("mac")
			if _, err := net.ParseMAC(mac); err != nil {
				http.Error(w, "zły adres MAC", http.StatusBadRequest)
				return
			}
			if err := do(mac); err != nil {
				http.Error(w, err.Error(), http.StatusNotFound)
				return
			}
			writeJSON(w, map[string]string{"mac": mac, "status": "ok"})
		})
	}
	mux.HandleFunc("POST /api/devices/{mac}/approve", decide(d.Approve))
	mux.HandleFunc("POST /api/devices/{mac}/block", decide(d.Block))

	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		<-stop
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()
	logf("api: http://%s (token: %v)", addr, token != "")
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		logf("api: %v", err)
	}
}

// csvStart ustawia nagłówki pliku do pobrania, BOM UTF-8 i zwraca writer z wybranym separatorem.
func csvStart(w http.ResponseWriter, r *http.Request, base string) *csv.Writer {
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-%s.csv"`, base, time.Now().Format("20060102-150405")))
	_, _ = w.Write([]byte("\xef\xbb\xbf"))
	cw := csv.NewWriter(w)
	cw.Comma = ';'
	if r.URL.Query().Get("sep") == "," {
		cw.Comma = ','
	}
	return cw
}

// protoString: "TCP=12 UDP=3" w stałej kolejności.
func protoString(p map[string]uint64) string {
	keys := make([]string, 0, len(p))
	for k := range p {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%d", k, p[k]))
	}
	return strings.Join(parts, " ")
}

// safe chroni przed "CSV injection": komórka zaczynająca się od = + - @ byłaby w Excelu
// wykonana jako formuła (nazwy urządzeń wpisuje użytkownik, producent/komunikat to dane z sieci).
func safe(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}
