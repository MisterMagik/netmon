// Package quarantine izoluje od sieci urządzenia o statusie "pending" lub "blocked",
// wysyłając im (i tylko im - ruch jednostkowy, nie broadcast) sfałszowane odpowiedzi ARP,
// jakoby adres bramy należał do interfejsu monitora. Urządzenie traci w ten sposób
// łączność z bramą, dopóki nie zostanie zatwierdzone (status "approved"). Po zatwierdzeniu
// program aktywnie NAPRAWIA pamięć podręczną ARP urządzenia: wysyła mu kilka prawdziwych
// odpowiedzi z faktycznym adresem bramy, zamiast czekać, aż błędny wpis sam wygaśnie.
//
// UWAGA PRAWNA I ETYCZNA: to jest technika ARP spoofing/poisoning. Używaj jej WYŁĄCZNIE
// w sieci, którą administrujesz (np. własna sieć domowa). Zastosowanie wobec sieci, do
// której nie masz prawa administracyjnego, jest nielegalne niezależnie od intencji.
//
// Ograniczenia:
//   - działa tylko na Linuksie (wymaga gniazda raw / CAP_NET_RAW),
//   - naprawa po zatwierdzeniu wymaga poznania prawdziwego adresu MAC bramy (ResolveMAC);
//     jeśli się to nie uda, program i tak przestaje wysyłać fałszywe ARP, a wpis wygaśnie
//     sam, tylko wolniej,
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

// Sender wysyła pojedynczą, jednostkową (nie broadcast) ramkę ARP typu "reply":
// "srcIP jest pod srcMAC", adresowaną wprost do dstMAC/dstIP. Implementacja zależna
// od systemu, patrz quarantine_linux.go.
type Sender interface {
	Send(srcMAC net.HardwareAddr, srcIP net.IP, dstMAC net.HardwareAddr, dstIP net.IP) error
	// ResolveMAC pyta o prawdziwy adres MAC dla danego IP (zwykły, niesfałszowany ARP)
	// i czeka maksymalnie timeout na odpowiedź.
	ResolveMAC(ip net.IP, timeout time.Duration) (net.HardwareAddr, error)
	Close() error
}

const (
	// correctionBursts/correctionGap: po zatwierdzeniu urządzenia wysyłamy tyle prawdziwych
	// odpowiedzi ARP w tych odstępach, żeby szybko nadpisać poprzedni, fałszywy wpis.
	correctionBursts = 6
	correctionGap    = 500 * time.Millisecond
)

type Guard struct {
	sender    Sender
	gatewayIP net.IP
	ownMAC    net.HardwareAddr
	interval  time.Duration
	log       func(string, ...any)

	gatewayMAC net.HardwareAddr // poznawany leniwie, przy pierwszej potrzebie
	prevStatus map[string]string
}

func New(sender Sender, gatewayIP net.IP, ownMAC net.HardwareAddr, logf func(string, ...any)) *Guard {
	return &Guard{
		sender: sender, gatewayIP: gatewayIP, ownMAC: ownMAC, interval: time.Second,
		log: logf, prevStatus: map[string]string{},
	}
}

// gateway zwraca prawdziwy MAC bramy, poznając go przy pierwszym wywołaniu (zwykłe ARP,
// nie fałszywe) i zapamiętując na później.
func (g *Guard) gateway() net.HardwareAddr {
	if g.gatewayMAC != nil {
		return g.gatewayMAC
	}
	mac, err := g.sender.ResolveMAC(g.gatewayIP, 2*time.Second)
	if err != nil {
		g.log("quarantine: nie udało się ustalić prawdziwego MAC bramy (%v) - naprawa po zatwierdzeniu będzie wolniejsza (wpis wygaśnie sam)", err)
		return nil
	}
	g.gatewayMAC = mac
	return mac
}

// correct wysyła urządzeniu serię prawdziwych odpowiedzi ARP z prawdziwym MAC bramy,
// żeby jak najszybciej nadpisać wpis, który wcześniej fałszowaliśmy.
func (g *Guard) correct(macStr string, mac net.HardwareAddr, ip net.IP) {
	gwMAC := g.gateway()
	if gwMAC == nil {
		return
	}
	g.log("quarantine: naprawiam pamięć ARP mac=%s ip=%s (%d razy co %s)", macStr, ip, correctionBursts, correctionGap)
	for i := 0; i < correctionBursts; i++ {
		if err := g.sender.Send(gwMAC, g.gatewayIP, mac, ip); err != nil {
			g.log("quarantine: naprawa %s: %v", macStr, err)
			return
		}
		time.Sleep(correctionGap)
	}
}

// Run co sekundę wysyła fałszywe ARP do każdego urządzenia pending/blocked, dopóki stop
// się nie zamknie. Częstotliwość raz na sekundę jest celowa: typowy wpis w pamięci
// podręcznej ARP odświeża się co kilka-kilkadziesiąt sekund, więc trzeba go "nadpisywać"
// częściej niż to następuje. Gdy urządzenie przechodzi z pending/blocked na approved,
// od razu (asynchronicznie) wysyła mu serię prawdziwych odpowiedzi ARP (zob. correct).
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
			seen := map[string]bool{}
			for macStr, d := range l.Snapshot() {
				seen[macStr] = true
				was := g.prevStatus[macStr]
				g.prevStatus[macStr] = d.Status

				mac, err := net.ParseMAC(macStr)
				if err != nil {
					continue
				}
				ip := net.ParseIP(d.IP)
				if ip == nil {
					continue
				}

				switch d.Status {
				case store.StatusPending, store.StatusBlocked:
					if err := g.sender.Send(g.ownMAC, g.gatewayIP, mac, ip.To4()); err != nil {
						g.log("quarantine: wysyłka do %s: %v", macStr, err)
					}
				case store.StatusApproved:
					if was == store.StatusPending || was == store.StatusBlocked {
						go g.correct(macStr, mac, ip.To4())
					}
				}
			}
			// urządzenie usunięte z bazy (np. ręczna edycja pliku) - nie śledzimy go dalej
			for macStr := range g.prevStatus {
				if !seen[macStr] {
					delete(g.prevStatus, macStr)
				}
			}
		}
	}
}
