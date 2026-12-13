# PacketScope — konfiguracja i uruchamianie

Ten przewodnik opisuje konfigurację PacketScope w systemie Linux z rodziny
Debian/Ubuntu. PacketScope ma dwa niezależne dashboardy: analizę dostarczonych
plików PCAP oraz lokalny monitor przechwytywania. Przechwytuj wyłącznie ruch,
do którego masz upoważnienie.

## 1. Wymagania

- Python 3.13
- Rust i Cargo 1.83 lub nowsze
- Wireshark z programami `dumpcap` i `tshark` — TShark używa silnika
  przechwytywania `dumpcap`
- uprawnienia konta do przechwytywania na wybranym interfejsie (potrzebne
  tylko dla lokalnego monitora)

Sprawdź dostępność narzędzi:

```sh
python3.13 --version
rustc --version
cargo --version
command -v dumpcap
command -v tshark
```

Wersja Pythona w projekcie jest ustawiona na 3.13. Jeżeli `python3.13` nie
jest dostępny, zainstaluj tę wersję przed utworzeniem środowiska wirtualnego.

## 2. Instalacja projektu

W terminalu przejdź do katalogu głównego repozytorium i wykonaj:

```sh
python3.13 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install --editable ".[test]"
cargo build --release --manifest-path rust/packetscope-parser/Cargo.toml
```

Po aktywowaniu środowiska wirtualnego kolejne polecenia `python` i
`streamlit` będą korzystać z `.venv`. Środowisko trzeba aktywować ponownie
w każdym nowym terminalu:

```sh
source .venv/bin/activate
```

## 3. Uprawnienia do lokalnego przechwytywania

PacketScope używa `dumpcap` do wyświetlenia interfejsów, a TShark do
przechwytywania i strumieniowego przekazywania metadanych pakietów. TShark i
aplikacja graficzna Wireshark korzystają z tego samego mechanizmu
przechwytywania, dlatego samo przełączenie na TShark nie naprawi błędu
`Permission denied`.

Na Debianie/Ubuntu administrator może skonfigurować przechwytywanie dla
upoważnionego konta systemowego:

```sh
sudo dpkg-reconfigure wireshark-common
```

Jeżeli instalator zapyta, czy użytkownicy niebędący administratorem mogą
przechwytywać pakiety, wybierz `Yes`. Następnie administrator może dodać
konkretne konto do grupy `wireshark`:

```sh
sudo usermod -aG wireshark NAZWA_UŻYTKOWNIKA
```

Zastąp `NAZWA_UŻYTKOWNIKA` nazwą konta, na którym uruchamiasz PacketScope.
Po zmianie wyloguj się i zaloguj ponownie (albo uruchom nową sesję systemową),
a następnie sprawdź:

```sh
id -nG
dumpcap -D
```

Pierwsze polecenie powinno pokazać grupę `wireshark`, a drugie listę
dostępnych interfejsów. Jeśli dystrybucja konfiguruje `dumpcap` inaczej,
skorzystaj z jej dokumentacji lub pomocy administratora. Nie ustawiaj
`chmod 777`, nie uruchamiaj dashboardu przez `sudo` i nie zmieniaj ręcznie
uprawnień systemowych bez autoryzacji.

W tym środowisku `/usr/bin/dumpcap` należy do grupy `wireshark`, a konto bez
członkostwa w tej grupie nie może go uruchomić. To wyjaśnia odmowę dostępu
niezależnie od tego, czy interfejs uruchamia PacketScope, TShark czy Wireshark.

## 4. Uruchomienie analizy offline

W aktywnym środowisku wirtualnym, z katalogu repozytorium:

```sh
streamlit run app.py --server.address 127.0.0.1 --server.port 8501
```

Otwórz `http://127.0.0.1:8501`. W dashboardzie wybierz plik PCAP/PCAPNG
i uruchom analizę. Upload jest ograniczony do 100 MiB, a przebieg analizy do
1 000 000 rekordów pakietów. Plik przesłany do analizy offline nie jest
archiwizowany przez lokalny monitor.

### Protokoły widoczne w PacketScope

W statystykach ruchu PacketScope rozpoznaje `tcp`, `udp`, `icmp`, `icmpv6`
i `igmp`. Inne wartości pola IP protocol / IPv6 next header są pokazywane jako
`ip-N`, gdzie `N` jest numerem protokołu. Adresy IPv4 i IPv6 są obsługiwane;
ramki nie-IP, takie jak ARP, są pomijane przez parser. HTTP nie jest osobną
wartością protokołu w statystykach — sygnatury HTTP analizują czytelne żądania
HTTP/1 przenoszone przez TCP. HTTPS pozostaje zaszyfrowanym ruchem TCP i jego
URI nie jest dostępne do inspekcji.

## 5. Uruchomienie lokalnego monitora

Uruchom w drugim terminalu (również z aktywnym `.venv`):

```sh
streamlit run live_app.py --server.address 127.0.0.1 --server.port 8502
```

Otwórz `http://127.0.0.1:8502`, wybierz jeden lokalny interfejs i opcjonalnie
ustaw filtr portu. Przechwytywanie trwa do kliknięcia **Stop capture and
analyze**. Najnowsze alerty detekcji, reguł własnych i sygnatur HTTP są
wyświetlane podczas przechwytywania; pełne podsumowanie ruchu i analiza
zarchiwizowanych plików są dostępne po jego zatrzymaniu.

Pliki są zapisywane jako `.pcap` w katalogu `PCAP/` w głównym katalogu
repozytorium. Katalog jest tworzony automatycznie i ignorowany przez Git,
ponieważ przechwycenia mogą zawierać wrażliwe dane. Ring buffer Wiresharka
rotuje pliki o rozmiarze około 64 MiB i utrzymuje archiwum do 10 GB, usuwając
najstarsze zamknięte pliki, gdy potrzebne jest miejsce. Limit przechwytywanych
danych wynosi 256 bajtów na pakiet. Zachowuj i udostępniaj te pliki wyłącznie
zgodnie z posiadanym upoważnieniem.

PacketScope nie nakłada limitu czasu na sesję. Zatrzymaj ją przyciskiem
**Stop capture and analyze**. Po zatrzymaniu pliki pozostają w archiwum i można je
ponownie analizować w dashboardzie: wybierz jeden lub kilka plików z listy i
kliknij **Analyze selected captures**. Pliki są analizowane chronologicznie.
Limit analizy w monitorze i archiwum domyślnie wynosi 1 000 000 pakietów i można go zwiększyć do 10 000 000.
Przekroczenie limitu w analizie końcowej lub archiwalnej zgłasza błąd, ale nie
usuwa ani nie modyfikuje zarchiwizowanych plików. Limit dotyczy analizy, nie
czasu ani długości przechwytywania.

Monitor używa TShark do jednoczesnego zapisu obrotowych plików PCAP i
strumieniowego przekazywania metadanych pakietów do detekcji. TShark korzysta
z tego samego mechanizmu przechwytywania Wiresharka (`dumpcap`); nie omija
uprawnień systemowych. Dla detekcji na żywo obowiązuje limit z formularza
przechwytywania (domyślnie 1 000 000 rekordów, maksymalnie 10 000 000).
Po osiągnięciu limitu przechwytywanie trwa dalej, ale alerty na żywo są
wstrzymane; po zatrzymaniu końcowa analiza zgłosi przekroczenie limitu, a PCAP
pozostaną dostępne do analizy po zwiększeniu limitu lub wybraniu mniejszego
zestawu.
Sygnatury HTTP korzystają z reassembly TCP w TShark, więc mogą dopasować
czytelne żądanie HTTP/1 podzielone między segmenty TCP, także gdy docierają
nie po kolei.

Analiza offline również składa segmenty TCP przed rozpoznaniem URI. Ze względu
na limity zasobów parser utrzymuje maksymalnie 2 048 aktywnych kierunków
połączeń, do 8 KiB zrekonstruowanego strumienia oraz do 8 KiB segmentów
oczekujących (maksymalnie 32) na kierunek. Nieaktywne stany są usuwane po
100 000 segmentów TCP. HTTP/2 i odszyfrowywanie HTTPS nie są obsługiwane.

Monitor nie włącza trybu promiscuous ani monitor mode i nie wybiera
automatycznie wszystkich interfejsów. Nie uruchamiaj monitorowania sieci lub
urządzeń, których nie jesteś upoważniony sprawdzać.

Jeśli `dumpcap` lub TShark nie są w `PATH`, można wskazać ich ścieżki przed
uruchomieniem:

```sh
export PACKETSCOPE_DUMPCAP=/usr/bin/dumpcap
export PACKETSCOPE_TSHARK=/usr/bin/tshark
```

## 6. Parser i testy

Parser można uruchomić osobno, podając ścieżkę do pliku:

```sh
cargo run --release --manifest-path rust/packetscope-parser/Cargo.toml -- path/to/capture.pcap
```

Testy integracyjne wymagają parsera w katalogu `rust/packetscope-parser/target/debug/`.
Wersja zbudowana z opcją `--release` trafia do osobnego katalogu.
W katalogu głównym projektu aktywuj środowisko wirtualne, zbuduj parser
w trybie debug i uruchom testy.

```sh
cargo build --manifest-path rust/packetscope-parser/Cargo.toml --locked
python -m pytest
```

Obsługiwany podzbiór reguł HTTP, JSONL, ograniczenia parsera i pozostałe
szczegóły opisuje [README](../README.md) oraz [zakres MVP](MVP_SCOPE.md).
