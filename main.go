// netmon: cykliczny skan ARP + pasywny nasłuch. Nowy MAC => wpis w syslog.
// Tylko biblioteka standardowa. Linux (AF_PACKET), wymaga CAP_NET_RAW.
package main

import (
	"flag"
	"log"
	"net"
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"netmon/internal/api"
	"netmon/internal/arp"
	"netmon/internal/logging"
	"netmon/internal/monitor"
	"netmon/internal/quarantine"
	"netmon/internal/store"
)

func main() {
	iface := flag.String("iface", "", "interfejs sieciowy (domyślnie: pierwszy aktywny z IPv4)")
	interval := flag.Duration("interval", 60*time.Second, "odstęp między skanami")
	defDB := "/var/lib/netmon/known_macs.json"
	if runtime.GOOS == "windows" {
		defDB = "known_macs.json"
	}
	db := flag.String("db", defDB, "plik ze znanymi urządzeniami")
	offline := flag.Duration("offline-after", 15*time.Minute, "po jakim czasie bez odpowiedzi zgłosić OFFLINE (0 = wyłączone)")
	tag := flag.String("tag", "netmon", "tag syslog")
	remote := flag.String("syslog-remote", "", "opcjonalnie zdalny syslog, np. udp://10.0.0.5:514 lub tcp://siem:514")
	ouiPath := flag.String("oui", "", "plik OUI (format arp-scan: AABBCC<TAB>Vendor)")
	logfile := flag.String("logfile", "", "dodatkowo zapisuj logi do pliku (przydatne na Windows)")
	httpAddr := flag.String("http", "127.0.0.1:8080", "adres REST API + dashboardu (pusty = wyłączone)")
	token := flag.String("token", "", "token API (nagłówek Bearer lub ?token=); zalecany przy -http innym niż 127.0.0.1")
	quarantineOn := flag.Bool("quarantine", false, "izoluj nowe urządzenia (ARP spoofing) do ręcznej decyzji w dashboardzie - TYLKO we własnej sieci (Linux)")
	gatewayFlag := flag.String("gateway", "", "adres IP bramy do kwarantanny (domyślnie: wykrywany automatycznie, Linux)")
	flag.Parse()

	if runtime.GOOS == "windows" {
		log.SetFlags(log.LstdFlags) // konsola nie ma journald
	} else {
		log.SetFlags(0)
	}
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

	m := monitor.New(monitor.Config{
		Iface: ifc, OwnIP: ip4, Mask: mask, Interval: *interval, OfflineAfter: *offline,
		Quarantine: *quarantineOn,
	}, st, sc, store.LoadOUI(*ouiPath), lg)

	stop := make(chan struct{})
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	go func() { <-sig; close(stop) }()

	if *httpAddr != "" {
		go api.Serve(*httpAddr, *token, m, lg, stop, lg.Info)
	}

	if *quarantineOn {
		gw := net.ParseIP(*gatewayFlag)
		if gw == nil {
			var gwErr error
			gw, gwErr = quarantine.DetectGateway()
			if gwErr != nil {
				lg.Err("quarantine: nie udało się wykryć bramy (podaj -gateway): %v", gwErr)
				gw = nil
			}
		}
		if gw != nil {
			if sender, qErr := quarantine.NewSender(ifc); qErr != nil {
				lg.Err("quarantine: %v", qErr)
			} else {
				guard := quarantine.New(sender, gw.To4(), lg.Info)
				go guard.Run(m, stop)
			}
		}
	}

	m.Run(stop)
}
