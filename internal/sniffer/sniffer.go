// Package sniffer przechwytuje WSZYSTKIE ramki docierające do interfejsu (nie tylko ARP)
// i zlicza ruch per adres MAC: liczbę pakietów, bajtów i rozkład protokołów. Nie zapisuje
// ani nie analizuje treści pakietów (payloadu) - tylko nagłówki Ethernet/IP, żeby uniknąć
// przechowywania potencjalnie wrażliwych danych (hasła w nieszyfrowanych protokołach itp.).
//
// WAŻNE OGRANICZENIE FIZYCZNE: na typowej sieci ze switchem zwykły host widzi tylko:
//   - ruch broadcast/multicast (ARP, DHCP, mDNS...),
//   - ruch adresowany wprost do niego,
//   - RUCH URZĄDZEŃ W KWARANTANNIE (pakiet "quarantine" przekierowuje go tu fałszywym ARP).
//
// Żeby zobaczyć cały ruch WSZYSTKICH urządzeń, potrzebny jest port mirroring (SPAN) na
// switchu albo uruchomienie na samej bramie/routerze. Tryb promiscuous tu ustawiany nie
// zmienia tego na nowoczesnym switchu (w przeciwieństwie do starych hubów).
package sniffer

import "net"

// Observer jest wołany dla każdej przechwyconej ramki.
type Observer func(srcMAC net.HardwareAddr, bytes int, proto string, srcIP, dstIP net.IP)

type Sniffer interface {
	// Run blokuje do zamknięcia stop, wywołując observe dla każdej ramki.
	Run(observe Observer, stop <-chan struct{}, logErr func(string, ...any))
	Close() error
}
