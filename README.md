# netmon

Edycja wyłącznie pod Linux. Skan ARP co N sekund + pasywny nasłuch. Nowy MAC => wpis w
logu / syslog (WARNING). Jedna statyczna binarka, tylko biblioteka standardowa Go (plus
goscapy w domyślnym wariancie budowy - patrz niżej).

## Struktura
    main.go                      flagi i połączenie modułów
    internal/arp/arp.go          ramki ARP, walidacja MAC, lista hostów, interfejs Scanner
    internal/arp/arp_linux_goscapy.go  (domyślnie) goscapy - arping.Arping + sniff z filtrem BPF "arp"
    internal/arp/arp_linux_rawsock.go  (-tags rawsock) własne gniazdo AF_PACKET, bez goscapy
    internal/quarantine/               izolacja urządzeń "pending"/"blocked" (patrz niżej)
    internal/sniffer/                  przechwytywanie WSZYSTKICH pakietów (patrz niżej)
    internal/store/              baza znanych urządzeń (JSON), słownik producentów (OUI)
    internal/logging/            syslog + plik logu (-logfile)
    internal/monitor/            pętla skanu, wykrywanie nowych/zniknętych
    internal/api/                REST API (JSON) + dashboard (index.html wbudowany przez go:embed)

## Budowa i instalacja (wersja z goscapy)
Wymaga Go 1.26+ (goscapy) i internetu przy pierwszej budowie.
    make tidy             # pobiera goscapy, tworzy go.sum
    make build && sudo make install
Bez Go 1.26: `make build-rawsock` (ta sama funkcjonalność, tylko stdlib, bez goscapy).
    sudo systemctl enable --now netmon
    journalctl -t netmon -f

## Kwarantanna nowych urządzeń (-quarantine, tylko Linux)

UWAGA: to technika ARP spoofing/poisoning. Używaj WYŁĄCZNIE we własnej sieci, którą
administrujesz (np. sieć domowa). Zastosowanie wobec cudzej sieci jest nielegalne.

Włączona flagą `-quarantine`:
    sudo ./netmon -quarantine -http 127.0.0.1:8080

Działanie:
  - Urządzenia widoczne w pierwszym skanie (baseline) są "approved" - kwarantanna
    dotyczy tylko urządzeń, które dołączą PO starcie programu.
  - Nowe urządzenie dostaje status "pending": co 1 s program wysyła mu jednostkową
    (nie broadcast - inne urządzenia nie są naruszane) sfałszowaną odpowiedź ARP:
    "brama jest pod naszym adresem MAC". Urządzenie traci łączność z internetem/LAN.
  - Decyzję podejmujesz w dashboardzie (przyciski Zatwierdź/Blokuj) albo przez API:
        curl -X POST -H "Authorization: Bearer TOKEN" http://127.0.0.1:8080/api/devices/AA:BB:CC:DD:EE:FF/approve
        curl -X POST -H "Authorization: Bearer TOKEN" http://127.0.0.1:8080/api/devices/AA:BB:CC:DD:EE:FF/block
  - Po zatwierdzeniu program NIE czeka biernie: ustala prawdziwy adres MAC bramy
    (zwykłym zapytaniem ARP) i wysyła urządzeniu 6 prawdziwych odpowiedzi ARP co 500 ms,
    żeby jak najszybciej nadpisać poprzedni, fałszywy wpis. Jeśli brama nie odpowie w 2 s
    (np. chwilowo niedostępna), program loguje ostrzeżenie i po prostu czeka, aż wpis
    wygaśnie sam - nic się nie wywraca.
  - Brama jest wykrywana automatycznie (/proc/net/route) albo podaj ręcznie `-gateway`.
  - Status trzyma się w `known_macs.json` (pole "status"): approved / pending / blocked.
    Stare pliki bazy bez tego pola są przy wczytaniu traktowane jako approved.

Ograniczenia: nie chroni przed urządzeniem ze statyczną bramą wpisaną ręcznie;
wymaga CAP_NET_RAW tak jak reszta programu; brak wsparcia na Windows/macOS.

## Przechwytywanie ruchu (-capture, tylko Linux)

Flaga `-capture` włącza zliczanie CAŁEGO ruchu przechodzącego przez interfejs, nie tylko
ARP: liczbę pakietów, bajtów i rozkład protokołów (TCP/UDP/ICMP/ARP/inne) per urządzenie.
Zapisywane są WYŁĄCZNIE nagłówki (adresy, rozmiar, protokół) - program nigdy nie czyta ani
nie zapisuje treści pakietów (payloadu), żeby nie przechowywać np. haseł z nieszyfrowanych
protokołów.

    sudo ./netmon -capture -http 127.0.0.1:8080

Z `-capture` wykrywanie nowych urządzeń NIE jest już ograniczone do ramek ARP: każda
ramka z adresem IP (DHCP, mDNS, zwykły ruch TCP/UDP...) też jest sprawdzana tym samym
mechanizmem co ARP - jeśli MAC jest nieznany, urządzenie dostaje wpis NEW DEVICE tak samo,
jakby wysłało ARP. W praktyce każde urządzenie prędzej czy później wysyła ARP (żeby
dotrzeć do bramy), więc to głównie zabezpieczenie na wypadek nietypowych stosów sieciowych
lub bardzo krótkiego okna między pierwszym pakietem a pierwszym ARP danego urządzenia.

WAŻNE OGRANICZENIE FIZYCZNE: na typowej sieci ze switchem zwykły host NIE widzi cudzego
ruchu unicast - switch kieruje go tylko do właściwego portu. `-capture` (nawet z włączonym
trybem promiscuous) widzi realnie:
  - ruch broadcast/multicast (ARP, DHCP, mDNS, SSDP...),
  - ruch adresowany wprost do tej maszyny,
  - PEŁNY ruch urządzeń w kwarantannie (-quarantine) - bo fałszywy ARP przekierowuje
    ich pakiety wprost na kartę netmon, więc to jedyny sposób zobaczenia "całego" ruchu
    konkretnego urządzenia bez dodatkowego sprzętu.
Żeby zobaczyć ruch WSZYSTKICH urządzeń bez włączania kwarantanny, potrzebny jest port
mirroring (SPAN) skonfigurowany na switchu, albo uruchomienie netmon na samej bramie.

Liczniki (`packets`, `bytes`, `protocols`) widoczne są w `/api/devices` i w kolumnie
"Ruch" w dashboardzie. Aktualizowane są w pamięci na bieżąco; na dysk trafiają przy okazji
innego zdarzenia (żeby nie zapisywać pliku przy każdym pakiecie) - po restarcie mogą więc
być odrobinę nieaktualne, to świadomy kompromis wydajnościowy.

## Graf, własne nazwy, raporty CSV i dziennik per MAC

**Graf sieci** (dashboard, sekcja "Graf sieci"): w środku brama (wykrywana automatycznie albo `-gateway`;
bez niej węzeł "sieć"), dookoła urządzenia: zielone = online, pomarańczowe przerywane "?" = chcą się
przyłączyć, czerwone "✕" = zablokowane, szare = offline (pole "pokaż offline"). "Chce się przyłączyć" to:
(a) urządzenie ze statusem `pending` (tryb `-quarantine`) albo (b) nieznany MAC, który wysłał ARP probe
(nadawca 0.0.0.0, przed uzyskaniem IP) lub DHCP Discover (przy `-capture`) w ciągu ostatnich 3 minut -
zdarzenie `JOIN ATTEMPT` w logu. Kliknięcie węzła filtruje tabelę do tego MAC-a. Dane: `GET /api/graph`.

**Własne nazwy MAC -> nazwa**: kliknij komórkę "Nazwa" w tabeli (Enter zapisuje, Esc anuluje) albo
    curl -X POST -H "Authorization: Bearer TOKEN" -d '{"name":"Laptop Ani"}' http://127.0.0.1:8080/api/devices/AA:BB:CC:DD:EE:FF/name
albo wczytaj plik flagą `-names plik.csv` (linie `MAC;nazwa`, `#` = komentarz; separator `;`, `,` lub TAB).
Nazwa z pliku trafia do urządzeń bez nazwy (ręczna zmiana ma pierwszeństwo) i do urządzeń wykrytych później.
Nazwy są zapisywane w `known_macs.json` (pole "name") i widać je w logach (`name="..."`), grafie i CSV.

**Raporty CSV** (UTF-8 z BOM, separator `;` - polski Excel otwiera bez importu; `?sep=,` daje przecinek):
    GET /api/report/devices.csv            urządzenia: mac, nazwa, ip, producent, status, ruch...
    GET /api/report/events.csv[?mac=AA:..]  zdarzenia (ostatnie 2000 z pamięci), opcjonalnie jednego MAC-a
Przyciski są w dashboardzie (całość oraz "CSV" przy każdym MAC-u). Komórki zaczynające się od = + - @
dostają prefiks `'` (ochrona przed formułami Excela).

**Dziennik w dashboardzie**: zdarzenia są pogrupowane per MAC w zwijane sekcje (nagłówek: nazwa/MAC, IP,
ostatnie zdarzenie, liczba); w środku krótkie wiersze `czas | rodzaj | szczegóły` - kliknięcie wiersza
rozwija pełny tekst. Stan rozwinięcia jest pamiętany. Zdarzenia bez MAC trafiają do sekcji "System".
Format logów w syslogu/pliku (`-logfile`) się nie zmienił.

## REST API i dashboard
Domyślnie: http://127.0.0.1:8080 (flagi `-http`, `-token`; `-http ""` wyłącza).
    GET /                dashboard
    GET /healthz         status
    GET /api/devices     lista urządzeń
    GET /api/stats       liczniki: total, online, offline, new_24h
    GET /api/events      ostatnie zdarzenia (?limit=N, max 500)
    POST /api/devices/{mac}/approve   zatwierdź urządzenie (kończy kwarantannę)
    POST /api/devices/{mac}/block     zablokuj urządzenie na stałe
    POST /api/devices/{mac}/name      nadaj nazwę ({"name":"..."}, pusta = usuń)
    GET /api/graph                    węzły grafu (online/offline/joining/blocked)
    GET /api/report/devices.csv, /api/report/events.csv   raporty CSV
`/api/devices` z włączonym -capture dodatkowo zwraca pola "packets", "bytes", "protocols".
Dostęp z innych maszyn: `-http 0.0.0.0:8080 -token TAJNY`, potem http://IP:8080/?token=TAJNY
i `sudo firewall-cmd --add-port=8080/tcp --permanent && sudo firewall-cmd --reload`.
Token podawaj nagłówkiem `Authorization: Bearer TAJNY` lub `?token=`. Ruch nie jest szyfrowany (HTTP).
