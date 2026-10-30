// Package quarantine izoluje od sieci urządzenia o statusie "pending" lub "blocked",
// wysyłając im (i tylko im - ruch jednostkowy, nie broadcast) sfałszowane odpowiedzi ARP,
// jakoby adres bramy należał do interfejsu monitora. Urządzenie traci w ten sposób
// łączność z bramą, dopóki nie zostanie zatwierdzone (status "approved").
//
// UWAGA PRAWNA I ETYCZNA: to jest technika ARP spoofing/poisoning. Używaj jej WYŁĄCZNIE
// w sieci, którą administrujesz (np. własna sieć domowa). Zastosowanie wobec sieci, do
// której nie masz prawa administracyjnego, jest nielegalne niezależnie od intencji.
//
// Ograniczenia:
//   - działa tylko na Linuksie (wymaga gniazda raw / CAP_NET_RAW),
//   - po zatwierdzeniu urządzenia jego błędny wpis w pamięci podręcznej ARP wygasa
//     sam (zwykle w ciągu sekund do kilku minut); nie ma mechanizmu "naprawczego",
//   - nie zabezpiecza przed urządzeniem, które ma ręcznie (statycznie) wpisaną bramę.
package quarantine

import (
	"net"
	"time"

	"netmon/internal/store"
)

// Lister dostarcza bieżący stan urządzeń (zwykle *monitor.Monitor).
type Lister interface {
	Snapshot() map[string]store.Device
}

// Sender wysyła pojedynczą sfałszowaną ramkę ARP do konkretnego urządzenia (jednostkowo).
// Implementacja zależna od systemu, patrz quarantine_linux.go.
type Sender interface {
	SpoofGateway(targetMAC net.HardwareAddr, targetIP, gatewayIP net.IP) error
	Close() error
}

type Guard struct {
	sender    Sender
	gatewayIP net.IP
	interval  time.Duration
	log       func(string, ...any)
}

func New(sender Sender, gatewayIP net.IP, logf func(string, ...any)) *Guard {
	return &Guard{sender: sender, gatewayIP: gatewayIP, interval: time.Second, log: logf}
}

// Run co sekundę wysyła fałszywe ARP do każdego urządzenia pending/blocked, dopóki stop
// się nie zamknie. Częstotliwość raz na sekundę jest celowa: typowy wpis w pamięci
// podręcznej ARP odświeża się co kilka-kilkadziesiąt sekund, więc trzeba go "nadpisywać"
// częściej niż to następuje.
func (g *Guard) Run(l Lister, stop <-chan struct{}) {
	g.log("quarantine: aktywna, brama=%s", g.gatewayIP)
	defer g.sender.Close()
	t := time.NewTicker(g.interval)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			for macStr, d := range l.Snapshot() {
				if d.Status != store.StatusPending && d.Status != store.StatusBlocked {
					continue
				}
				mac, err := net.ParseMAC(macStr)
				if err != nil {
					continue
				}
				ip := net.ParseIP(d.IP)
				if ip == nil {
					continue
				}
				if err := g.sender.SpoofGateway(mac, ip.To4(), g.gatewayIP); err != nil {
					g.log("quarantine: wysyłka do %s: %v", macStr, err)
				}
			}
		}
	}
}
