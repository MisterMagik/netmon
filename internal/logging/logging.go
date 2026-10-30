// Package logging wysyła komunikaty na stderr oraz do: lokalnego syslog (Linux),
// zdalnego syslog (Linux) i/lub pliku logu (każdy system).
package logging

import (
	"fmt"
	"log"
	"os"
	"sync"
	"time"
)

type sink interface {
	Info(string) error
	Notice(string) error
	Warning(string) error
	Err(string) error
}

const ringSize = 500

// Event to wpis w pamięciowym dzienniku zdarzeń (dla API).
type Event struct {
	Time  time.Time `json:"time"`
	Level string    `json:"level"`
	Msg   string    `json:"msg"`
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
	l.ring = append(l.ring, Event{time.Now(), level, msg})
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
