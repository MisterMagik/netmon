# NETMON   

Skan ARP co N sekund (+ pasywny nasłuch na Linuxie). Nowy MAC => wpis w logu / syslog (WARNING).
Jedna statyczna binarka, tylko biblioteka standardowa Go.

## Struktura
    main.go                      flagi i połączenie modułów
    internal/arp/arp.go          ramki ARP, walidacja MAC, lista hostów, interfejs Scanner
    internal/arp/arp_linux_goscapy.go  Linux (domyślnie): goscapy - arping.Arping + sniff z filtrem BPF "arp"
    internal/arp/arp_linux_rawsock.go  Linux (-tags rawsock): własne gniazdo AF_PACKET, bez goscapy
    internal/quarantine/               Linux: izolacja urządzeń "pending"/"blocked"
    internal/arp/arp_windows.go  Windows: SendARP z iphlpapi.dll (tylko skan okresowy)
    internal/store/              baza znanych urządzeń (JSON), słownik producentów (OUI)
    internal/logging/            syslog (Linux) + plik logu (-logfile, każdy system)
    internal/monitor/            pętla skanu, wykrywanie nowych/zniknętych
    internal/api/                REST API (JSON) + dashboard (index.html)

## Linux (AlmaLinux) - wersja z goscapy
Wymaga Go 1.26+ (goscapy) i internetu przy pierwszej budowie. goscapy działa tylko na Linuxie i macOS.
    - make tidy             # pobiera goscapy, tworzy go.sum
    - make build && sudo make install.
    
Bez Go 1.26: `make build-rawsock` (ta sama funkcjonalność, tylko stdlib).
    - sudo systemctl enable --now netmon
    - journalctl -t netmon -f

## Windows (testy)
    make windows              # lub: GOOS=windows go build -o netmon.exe .
    netmon.exe -interval 30s -logfile netmon.log
- Nie wymaga Npcap ani administratora, baza domyślnie - known_macs.json w bieżącym katalogu.
- Ograniczenia: brak pasywnego nasłuchu, brak syslog (-logfile zamiast tego).
- Pierwszy skan to baseline - zapisuje urządzenia bez alarmów, reset baseline - usunac known_macs.json.

## Kwarantanna nowych urządzeń (-quarantine, tylko Linux)

Włączona flagą `-quarantine`:
    sudo ./netmon -quarantine -http 127.0.0.1:8080

Działanie:
  - Urządzenia widoczne w pierwszym skanie (baseline) są "approved" - kwarantanna
    dotyczy tylko urządzeń, które dołączą PO starcie programu.
  - Nowe urządzenie dostaje status "pending": co 1 s program wysyła mu jednostkową
    (nie broadcast - inne urządzenia nie są naruszane) sfałszowaną odpowiedź ARP:
    "brama jest pod naszym adresem MAC". Urządzenie traci łączność z internetem/LAN.
  - Decyzja w dashboardzie (przyciski Zatwierdź/Blokuj) albo przez API:
    
        curl -X POST -H "Authorization: Bearer TOKEN" http://127.0.0.1:8080/api/devices/AA:BB:CC:DD:EE:FF/approve
        curl -X POST -H "Authorization: Bearer TOKEN" http://127.0.0.1:8080/api/devices/AA:BB:CC:DD:EE:FF/block
  - Po zatwierdzeniu program przestaje wysyłać fałszywe ARP; błędny wpis w pamięci
    podręcznej urządzenia wygasa sam, zwykle w ciągu sekund do paru minut.
  - Brama jest wykrywana automatycznie (/proc/net/route) albo ręcznie `-gateway`.
  - Status trzyma się w `known_macs.json` (pole "status"): approved / pending / blocked.
    Stare pliki bazy bez tego pola są przy wczytaniu traktowane jako approved.

Ograniczenia: nie chroni przed urządzeniem ze statyczną bramą wpisaną ręcznie;
wymaga CAP_NET_RAW tak jak reszta programu; brak wsparcia na Windows/macOS.

## REST API i dashboard
Domyślnie: http://127.0.0.1:8080 (flagi `-http`, `-token`; `-http ""` wyłącza).

    GET /                dashboard
    GET /healthz         status
    GET /api/devices     lista urządzeń
    GET /api/stats       liczniki: total, online, offline, new_24h
    GET /api/events      ostatnie zdarzenia (?limit=N, max 500)
    POST /api/devices/{mac}/approve   zatwierdź urządzenie (kończy kwarantannę)
    POST /api/devices/{mac}/block     zablokuj urządzenie na stałe
    
Dostęp z innych maszyn: `-http 0.0.0.0:8080 -token TAJNY`, potem http://IP:8080/?token=TAJNY
i `sudo firewall-cmd --add-port=8080/tcp --permanent && sudo firewall-cmd --reload`.
Token podawac nagłówkiem `Authorization: Bearer TAJNY` lub `?token=`. Ruch nie jest szyfrowany (HTTP).
