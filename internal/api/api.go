// Package api: REST API (JSON) + dashboard (embed). Tylko biblioteka standardowa.
package api

import (
	"context"
	"crypto/subtle"
	_ "embed"
	"encoding/json"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"netmon/internal/logging"
	"netmon/internal/store"
)

//go:embed index.html
var indexHTML []byte

type Devices interface {
	Snapshot() map[string]store.Device
	Approve(mac string) error
	Block(mac string) error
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
		if n <= 0 || n > 500 {
			n = 100
		}
		writeJSON(w, ev.Recent(n))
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
