// Package logging wysyła komunikaty na stderr oraz do: lokalnego syslog (Linux),
// zdalnego syslog (Linux) i/lub pliku logu (każdy system).
package logging

import (
	"fmt"
	"log"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

type sink interface {
	Info(string) error
	Notice(string) error
	Warning(string) error
	Err(string) error
}

const ringSize = 2000

// Event to wpis w pamięciowym dzienniku zdarzeń (dla API).
// Pola Kind/MAC/IP/Detail są wyciągane z tekstu komunikatu (patrz parseMsg), dzięki czemu
// dashboard może grupować zdarzenia per MAC i pokazywać krótkie wiersze zamiast całych zdań.
type Event struct {
	Time   time.Time `json:"time"`
	Level  string    `json:"level"`
	Msg    string    `json:"msg"`
	Kind   string    `json:"kind,omitempty"`   // np. "NEW DEVICE", "DEVICE OFFLINE", "quarantine"
	MAC    string    `json:"mac,omitempty"`    // pusty dla zdarzeń systemowych
	IP     string    `json:"ip,omitempty"`     // pierwszy "ip=" z komunikatu
	Detail string    `json:"detail,omitempty"` // komunikat bez rodzaju i bez "mac=..."
}

var (
	reMAC  = regexp.MustCompile(`\bmac=([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})`)
	reIP   = regexp.MustCompile(`\bip=([0-9.]+)`)
	reKind = regexp.MustCompile(`^([A-Z]+(?: [A-Z]+)*)\s`)
)

// parseMsg rozbija komunikat na rodzaj, MAC, IP i resztę (szczegóły).
func parseMsg(msg string) (kind, mac, ip, detail string) {
	detail = msg
	if m := reKind.FindStringSubmatch(msg); m != nil {
		kind = m[1]
		detail = strings.TrimPrefix(detail, m[0])
	} else if i := strings.Index(msg, ": "); i > 0 && i <= 16 && !strings.Contains(msg[:i], " ") {
		kind = msg[:i] // np. "quarantine", "capture", "api", "start"
		detail = msg[i+2:]
	}
	if m := reMAC.FindStringSubmatch(msg); m != nil {
		mac = strings.ToLower(m[1])
		detail = strings.Replace(detail, m[0], "", 1)
	}
	if m := reIP.FindStringSubmatch(msg); m != nil {
		ip = m[1]
	}
	return kind, mac, ip, strings.Join(strings.Fields(detail), " ")
}

type Logger struct {
	sinks []sink
	mu    sync.Mutex
	ring  []Event
}

// Recent zwraca do n ostatnich zdarzeń, najnowsze pierwsze.
func (l *Logger) Recent(n int) []Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := []Event{}
	for i := len(l.ring) - 1; i >= 0 && len(out) < n; i-- {
		out = append(out, l.ring[i])
	}
	return out
}

// New: tag = nazwa w syslog; remote np. "udp://10.0.0.5:514" (tylko Linux); logfile = ścieżka pliku (opcjonalnie).
func New(tag, remote, logfile string) (*Logger, error) {
	l := &Logger{}
	if s, err := openLocal(tag); err != nil {
		log.Printf("lokalny syslog niedostępny: %v", err)
	} else if s != nil {
		l.sinks = append(l.sinks, s)
	}
	if remote != "" {
		s, err := dialRemote(tag, remote)
		if err != nil {
			return nil, err
		}
		l.sinks = append(l.sinks, s)
	}
	if logfile != "" {
		f, err := os.OpenFile(logfile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
		if err != nil {
			return nil, fmt.Errorf("plik logu: %w", err)
		}
		l.sinks = append(l.sinks, &fileSink{f: f})
	}
	return l, nil
}

func (l *Logger) emit(level string, send func(sink, string) error, f string, a ...any) {
	msg := fmt.Sprintf(f, a...)
	log.Print(msg)
	l.mu.Lock()
	kind, mac, ip, detail := parseMsg(msg)
	l.ring = append(l.ring, Event{Time: time.Now(), Level: level, Msg: msg, Kind: kind, MAC: mac, IP: ip, Detail: detail})
	if len(l.ring) > ringSize {
		l.ring = l.ring[len(l.ring)-ringSize:]
	}
	l.mu.Unlock()
	for _, s := range l.sinks {
		_ = send(s, msg)
	}
}

func (l *Logger) Info(f string, a ...any) {
	l.emit("INFO", func(s sink, m string) error { return s.Info(m) }, f, a...)
}
func (l *Logger) Notice(f string, a ...any) {
	l.emit("NOTICE", func(s sink, m string) error { return s.Notice(m) }, f, a...)
}
func (l *Logger) Warn(f string, a ...any) {
	l.emit("WARNING", func(s sink, m string) error { return s.Warning(m) }, f, a...)
}
func (l *Logger) Err(f string, a ...any) {
	l.emit("ERROR", func(s sink, m string) error { return s.Err(m) }, f, a...)
}

type fileSink struct {
	mu sync.Mutex
	f  *os.File
}

func (s *fileSink) write(level, msg string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := fmt.Fprintf(s.f, "%s %-7s %s\n", time.Now().Format(time.RFC3339), level, msg)
	return err
}
func (s *fileSink) Info(m string) error    { return s.write("INFO", m) }
func (s *fileSink) Notice(m string) error  { return s.write("NOTICE", m) }
func (s *fileSink) Warning(m string) error { return s.write("WARNING", m) }
func (s *fileSink) Err(m string) error     { return s.write("ERROR", m) }
