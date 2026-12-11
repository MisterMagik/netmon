// netmon: cykliczny skan ARP + pasywny nasłuch. Nowy MAC => wpis w syslog.
// Tylko biblioteka standardowa. Linux (AF_PACKET), wymaga CAP_NET_RAW.
package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"netmon/internal/api"
	"netmon/internal/arp"
	"netmon/internal/logging"
	"netmon/internal/monitor"
	"netmon/internal/quarantine"
	"netmon/internal/sniffer"
	"netmon/internal/store"
)

func main() {
	iface := flag.String("iface", "", "interfejs sieciowy (domyślnie: pierwszy aktywny z IPv4)")
	interval := flag.Duration("interval", 60*time.Second, "odstęp między skanami")
	db := flag.String("db", "/var/lib/netmon/known_macs.json", "plik ze znanymi urządzeniami")
	offline := flag.Duration("offline-after", 15*time.Minute, "po jakim czasie bez odpowiedzi zgłosić OFFLINE (0 = wyłączone)")
	tag := flag.String("tag", "netmon", "tag syslog")
	remote := flag.String("syslog-remote", "", "opcjonalnie zdalny syslog, np. udp://10.0.0.5:514 lub tcp://siem:514")
	ouiPath := flag.String("oui", "", "plik OUI (format arp-scan: AABBCC<TAB>Vendor)")
	namesPath := flag.String("names", "", "plik z własnymi nazwami urządzeń (linie: MAC;nazwa), np. /etc/netmon/names.csv; nazwy można też zmieniać w dashboardzie")
	logfile := flag.String("logfile", "", "dodatkowo zapisuj logi do pliku")
	httpAddr := flag.String("http", "127.0.0.1:8080", "adres REST API + dashboardu (pusty = wyłączone)")
	token := flag.String("token", "", "token API (nagłówek Bearer lub ?token=); zalecany przy -http innym niż 127.0.0.1")
	quarantineOn := flag.Bool("quarantine", false, "izoluj nowe urządzenia (ARP spoofing) do ręcznej decyzji w dashboardzie - TYLKO we własnej sieci (Linux)")
	gatewayFlag := flag.String("gateway", "", "adres IP bramy do kwarantanny (domyślnie: wykrywany automatycznie, Linux)")
	captureOn := flag.Bool("capture", false, "zliczaj CAŁY ruch (nagłówki, nie treść) per urządzenie - tryb promiscuous, Linux. Na switchowanej sieci widać głównie broadcast, własny i kwarantannowy ruch - patrz README")
	flag.Parse()

	log.SetFlags(0)
	lg, err := logging.New(*tag, *remote, *logfile)
	if err != nil {
		log.Fatal(err)
	}
	fail := func(err error) { lg.Err("%v", err); os.Exit(1) }

	ifc, ip4, mask, err := arp.PickInterface(*iface)
	if err != nil {
		fail(err)
	}
	if ones, _ := mask.Size(); ones < arp.MaxPrefix {
		lg.Warn("sieć większa niż /%d – skanuję tylko blok /%d wokół %s", arp.MaxPrefix, arp.MaxPrefix, ip4)
	}
	st, err := store.Load(*db)
	if err != nil {
		fail(err)
	}
	sc, err := arp.Open(ifc, ip4, mask)
	if err != nil {
		fail(err)
	}
	defer sc.Close()

	// Brama: z flagi albo z tabeli tras. Potrzebna do kwarantanny oraz jako środek grafu w dashboardzie
	// (brak bramy nie jest błędem - graf pokaże wtedy węzeł "sieć").
	gw := net.ParseIP(*gatewayFlag)
	var gwErr error
	if gw == nil {
		gw, gwErr = quarantine.DetectGateway()
	}

	m := monitor.New(monitor.Config{
		Iface: ifc, OwnIP: ip4, Mask: mask, Interval: *interval, OfflineAfter: *offline,
		Quarantine: *quarantineOn, Gateway: gw,
	}, st, sc, store.LoadOUI(*ouiPath), lg)

	if *namesPath != "" {
		names, warns, nErr := store.LoadNames(*namesPath)
		if nErr != nil {
			fail(fmt.Errorf("-names: %w", nErr))
		}
		for _, w := range warns {
			lg.Warn("names: %s", w)
		}
		m.SeedNames(names)
		lg.Info("names: wczytano %d nazw z %s", len(names), *namesPath)
	}

	stop := make(chan struct{})
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	go func() { <-sig; close(stop) }()

	if *httpAddr != "" {
		go api.Serve(*httpAddr, *token, m, lg, stop, lg.Info)
	}

	if *quarantineOn {
		if gw == nil {
			lg.Err("quarantine: nie udało się wykryć bramy (podaj -gateway): %v", gwErr)
		} else {
			if sender, qErr := quarantine.NewSender(ifc, ip4); qErr != nil {
				lg.Err("quarantine: %v", qErr)
			} else {
				guard := quarantine.New(sender, gw.To4(), ifc.HardwareAddr, lg.Info)
				go guard.Run(m, stop)
			}
		}
	}

	if *captureOn {
		if sn, snErr := sniffer.Open(ifc); snErr != nil {
			lg.Err("capture: %v", snErr)
		} else {
			lg.Info("capture: aktywne (tylko nagłówki, bez treści pakietów; wykrywanie urządzeń rozszerzone na cały ruch IP, nie tylko ARP)")
			go sn.Run(func(mac net.HardwareAddr, n int, proto string, srcIP, _ net.IP) {
				if srcIP != nil {
					m.Observe(mac, srcIP) // wykrywanie po KAŻDYM ruchu IP, nie tylko ARP
				}
				m.RecordTraffic(mac.String(), n, proto)
			}, stop, lg.Err)
			defer sn.Close()
		}
	}

	m.Run(stop)
}
