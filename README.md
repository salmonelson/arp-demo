# Demonstrator defensywny ARP

Samodzielne, odizolowane laboratorium do obserwacji ARP, alertów `arpwatch`,
statycznych wpisów sąsiadów, filtrowania ARP przez `nftables` i ramek PCAP.

## Uruchomienie

```sh
git clone <URL-repozytorium> && cd <nazwa-katalogu>
docker compose up -d --build
```

Uruchom sterowanie (tmux pokazuje trzy terminale kontenerów i dolny pasek
menu; polecenia sterujące są wysyłane do odpowiednich terminali):

```sh
./demo.sh
```

Na Windows/PowerShell użyj `python demo.py`. W wariancie `demo.sh` brak `tmux`
automatycznie uruchamia sterowanie terminalowe. Menu: `1`–`6` wybiera krok,
Enter przechodzi do następnego, `r` resetuje stan, `q` kończy i sprząta procesy.

### Sterowanie w przeglądarce

Można zamiast menu uruchomić lokalny panel:

```sh
python demo_web.py
```

Otwórz `http://127.0.0.1:8765`. Przyciski uruchamiają te same bezpieczne kroki,
a wykonywane komendy i ich wyniki nadal pojawiają się w terminalu. Dla poleceń
w kontenerach wyświetlana jest sama komenda, bez powtarzającego się prefiksu
`docker compose exec`. Panel nasłuchuje tylko na `localhost`; nie dodaje portu
do sieci Docker ani do interfejsu LAN hosta.
Pod przyciskami zobaczysz IP i MAC kontenerów, ich tablice sąsiadów ARP,
ostatnie wpisy `arpwatch` oraz stan pliku PCAP. Kliknij „Odśwież informacje”,
aby ponownie pobrać stan.

## Przebieg demonstracji

**Zacznij od monitoringu i wykonuj działania po kolei od góry.** Każdy przycisk
pokazuje też krótkie wyjaśnienie w przeglądarce.

**Monitoring ARP i zapis PCAP.** Na serwerze uruchamia `arpwatch`; obserwator
zapisuje ramki ARP do PCAP przez `tcpdump`. Ping serwera do klienta tworzy
bazowe mapowanie IP–MAC, które `arpwatch` zapisuje jako `new station`.
Przed krokiem 2 procesy monitorujące i ich pliki są czyszczone, a baza
`arpwatch` zaczyna od zera. Przed każdym kolejnym krokiem czyszczony jest jego
bieżący log przez ponowne uruchomienie `arpwatch`; baza mapowań pozostaje, aby
wykrywanie nadal porównywało poprzedni MAC. Dzięki temu kroki 3 i 5 pokazują
oddzielne, świeże alerty.

**Zmiana MAC i wykrycie.** Odtwarza kontener klienta z tym samym IP, ale nowym
MAC. Po usunięciu wcześniejszego wpisu sąsiada serwer wykonuje ping i ponownie
poznaje MAC klienta. `arpwatch` zgłasza `changed ethernet address`; terminal i
panel pokazują pełny alert, w tym stary i nowy MAC oraz czas wykrycia.

**Statyczne wpisy ARP.** Wpisuje poznane MAC-i jako statyczne mapowania IP–MAC
(`PERMANENT`) po obu stronach połączenia.

**Skutek statycznego ARP po zmianie MAC.** Odtwarza klienta z nowym MAC-em, ale
zachowuje statyczne mapowanie na serwerze. Klient wysyła ping, co pozwala
`arpwatch` zobaczyć nowy MAC; serwer nadal ma stary wpis `PERMANENT`, więc
odpowiedź nie dociera do klienta. Po ręcznej aktualizacji statycznego wpisu ping
znów działa. To pokazuje brak automatycznego uczenia i koszt obsługi statycznych
wpisów przy legalnej zmianie urządzenia — nie jest próbą spoofingu ani dowodem
blokowania takiego ataku. Na końcu zatrzymuje zapis PCAP i wyświetla jego ramki
ARP przez `tcpdump`.

Odtworzenie klienta z nowym MAC jest testem wykrywania zmiany mapowania IP–MAC;
nie jest aktywnym ARP spoofingiem.

**Filtr ARP nftables.** Usuwa statyczne wpisy, uczy dynamiczne mapowania i
zakłada na obu hostach reguły `arp` w łańcuchu `input`. Reguła zlicza i odrzuca
pakiet, który ogłasza znany adres IP z innym niż dozwolony adresem MAC. Następnie
klient jest legalnie odtwarzany z nowym MAC-em: serwer nie uczy się go, ping
nie przechodzi, a licznik reguły rośnie. Po zatwierdzeniu nowego MAC-a w regule
ping wraca. To test filtrowania niezatwierdzonej zmiany IP–MAC, nie test
aktywnego spoofingu. Reguły są czyszczone przy resecie, wyjściu i przejściu do
pozostałych kroków.

## Co oznaczają wyniki

- `new station`: arpwatch po raz pierwszy zobaczył adres IP/MAC.
- `changed ethernet address`: ten sam IP pojawił się z innym MAC. W pokazie
  wywołuje to odtworzenie kontenera klienta z nowym MAC.
- `PERMANENT`: system ma ręcznie przypięte mapowanie i nie uczy go dynamicznie.
- Licznik `nftables` przy regule `drop`: host otrzymał ogłoszenie ARP z
  niezatwierdzonym MAC-em i odrzucił je przed aktualizacją tablicy sąsiadów.

## PCAP i Wireshark

W kroku 5 program zatrzymuje `tcpdump` i wyświetla zapisane ramki ARP.
Plik `captures/arp-observe.pcap` można też otworzyć w Wiresharku przez
**File → Open**. Katalog `captures` jest podmontowany z hosta; pliki `.pcap`
są ignorowane przez Git.

## Ochrona w produkcji

Na przełącznikach włącz **DHCP Snooping** oraz **Dynamic ARP Inspection**,
ogranicz zaufane porty i monitoruj alerty zmian mapowania IP–MAC. Wpisy
statyczne są użyteczne w małych, kontrolowanych segmentach, ale nie zastępują
zabezpieczeń infrastruktury.

## Test

`bash test_smoke.sh` sprawdza pasywne uczenie ARP, alert zmiany MAC, zapis ramek
do PCAP i statyczne wpisy po obu stronach. Sprawdza też skutek legalnej zmiany
MAC przy wpisie stałym oraz filtr nftables: niezatwierdzony MAC jest odrzucany
(licznik `drop` rośnie), a po aktualizacji dozwolonego MAC-a łączność wraca.
Nie wysyła aktywnych spoofowanych ogłoszeń ARP. Na końcu wykonuje
`docker compose down`.
