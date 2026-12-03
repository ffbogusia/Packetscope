# PacketScope — konfiguracja i uruchamianie

Ten przewodnik opisuje konfigurację PacketScope w systemie Linux z rodziny
Debian/Ubuntu. PacketScope ma dwa niezależne dashboardy: analizę dostarczonych
plików PCAP oraz lokalny monitor przechwytywania. Przechwytuj wyłącznie ruch,
do którego masz upoważnienie.

## 1. Wymagania

- Python 3.13
- Rust i Cargo 1.83 lub nowsze
- Wireshark z programem `dumpcap` — jest to silnik przechwytywania używany
  również przez TShark
- uprawnienia konta do przechwytywania na wybranym interfejsie (potrzebne
  tylko dla lokalnego monitora)

Sprawdź dostępność narzędzi:

```sh
python3.13 --version
rustc --version
cargo --version
command -v dumpcap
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

PacketScope uruchamia `dumpcap` dostarczany przez Wireshark. TShark i aplikacja
graficzna Wireshark korzystają z tego samego mechanizmu przechwytywania,
dlatego samo przełączenie na TShark nie naprawi błędu `Permission denied`.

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

## 5. Uruchomienie lokalnego monitora

Uruchom w drugim terminalu (również z aktywnym `.venv`):

```sh
streamlit run live_app.py --server.address 127.0.0.1 --server.port 8502
```

Otwórz `http://127.0.0.1:8502`, wybierz jeden lokalny interfejs i opcjonalnie
ustaw filtr portu. Przechwytywanie trwa do kliknięcia **Stop capture and
analyze**. Alerty są liczone po zatrzymaniu, nie na żywo.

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
Limit analizy w monitorze i archiwum domyślnie wynosi 1 000 000 pakietów i
można go zwiększyć do 10 000 000. Osiągnięcie limitu zgłasza błąd, ale nie
usuwa ani nie modyfikuje zarchiwizowanych plików. Limit ten dotyczy analizy,
nie czasu ani długości przechwytywania.

Monitor nie włącza trybu promiscuous ani monitor mode i nie wybiera
automatycznie wszystkich interfejsów. Nie uruchamiaj monitorowania sieci lub
urządzeń, których nie jesteś upoważniony sprawdzać.

Jeśli `dumpcap` nie jest w `PATH`, wskaż jego ścieżkę przed uruchomieniem:

```sh
export PACKETSCOPE_DUMPCAP=/usr/bin/dumpcap
```

## 6. Parser i testy

Parser można uruchomić osobno, podając ścieżkę do pliku:

```sh
cargo run --release --manifest-path rust/packetscope-parser/Cargo.toml -- path/to/capture.pcap
```

Testy projektu uruchom z aktywnym środowiskiem wirtualnym:

```sh
python -m pytest
```

Obsługiwany podzbiór reguł HTTP, JSONL, ograniczenia parsera i pozostałe
szczegóły opisuje [README](../README.md) oraz [zakres MVP](MVP_SCOPE.md).
