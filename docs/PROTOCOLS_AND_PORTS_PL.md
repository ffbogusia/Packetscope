# Protokoły i porty w PacketScope

Ten dokument rozróżnia protokoły, które PacketScope rozpoznaje w rekordach
pakietów, od usług aplikacyjnych, których zawartości jeszcze nie analizuje.
Numery portów poniżej to typowe porty domyślne, a nie gwarancja, że dany ruch
korzysta właśnie z tej usługi.

## Co PacketScope rozpoznaje

Parser analizuje pakiety IPv4 i IPv6 oraz udostępnia adresy, protokół,
znaczniki TCP i — jeśli występują — porty źródłowy i docelowy. Dla TCP i UDP
port jest liczbą z zakresu 0–65535. Sam numer portu nie identyfikuje usługi.

| Protokół w PacketScope | Numer IP | Porty | Obecna obsługa |
| --- | ---: | --- | --- |
| TCP | 6 | Tak, 0–65535 | Rozpoznawane są segmenty, porty i flagi TCP. Parser składa ograniczone strumienie TCP na potrzeby ekstrakcji URI HTTP/1. |
| UDP | 17 | Tak, 0–65535 | Rozpoznawane są datagramy i porty; zawartość aplikacyjna UDP nie jest dekodowana. |
| ICMP | 1 | Nie | Protokół rozpoznawany; porty nie mają zastosowania. |
| ICMPv6 | 58 | Nie | Protokół rozpoznawany; porty nie mają zastosowania. |
| IGMP | 2 | Nie | Protokół rozpoznawany; porty nie mają zastosowania. |
| `ip-N` | Numer `N` | Nieznane parserowi / nie dotyczy | Etykieta zastępcza dla innego numeru protokołu IPv4 lub IPv6. |

Ramki nie-IP, w tym ARP, są pomijane przez parser. Obsługiwane typy łączy
przechwytywania obejmują Ethernet, Linux SLL, surowe IP i loopback.

### HTTP

HTTP nie jest osobnym protokołem transportowym ani osobną wartością w
statystykach PacketScope — jest analizowany jako czytelny ruch aplikacyjny
przenoszony przez TCP. PacketScope może odczytać URI żądania HTTP/1, także gdy
żądanie jest podzielone między segmenty TCP, i dopasować obsługiwane reguły
HTTP po `http_uri`.

Typowym portem HTTP jest TCP/80, ale reguły HTTP PacketScope nie są ograniczone
do tego portu. Wartość portu może być inna, a sam port 80 nie dowodzi, że
przesyłane dane są HTTP. HTTPS/TLS, HTTP/2 i HTTP/3 nie są dekodowane przez
sygnatury URI.

## Popularne protokoły i usługi jeszcze niedekodowane

Poniższe ruchy mogą być widoczne w PacketScope jako ogólne TCP lub UDP z
portami, ale aplikacja nie rozpoznaje ich zawartości ani nie udostępnia
dedykowanych sygnatur protokołu.

| Protokół / usługa | Typowe porty | Transport | Status w PacketScope |
| --- | --- | --- | --- |
| DNS | 53 | UDP i TCP | Brak dekodowania zapytań i odpowiedzi DNS. |
| DNS over TLS (DoT) | 853 | TCP | Brak dekodowania DNS/TLS. |
| DHCPv4 | 67 (serwer), 68 (klient) | UDP | Brak dekodowania DHCP. |
| DHCPv6 | 546 (klient), 547 (serwer) | UDP | Brak dekodowania DHCPv6. |
| HTTPS / TLS | 443 | Zwykle TCP | Widoczne jest TCP i port; zawartość TLS oraz URI HTTPS nie są analizowane. |
| QUIC / HTTP/3 | 443 | UDP | Widoczne jest UDP i port; brak dekodowania QUIC/HTTP/3. |
| SSH | 22 | TCP | Brak dekodowania protokołu SSH. |
| FTP | 21 (sterowanie), zwykle 20 (dane aktywne) | TCP | Brak dekodowania FTP. Tryb pasywny może używać innych portów. |
| SMTP | 25, 587, 465 | TCP | Brak dekodowania poczty SMTP. |
| POP3 / POP3S | 110 / 995 | TCP | Brak dekodowania poczty POP3. |
| IMAP / IMAPS | 143 / 993 | TCP | Brak dekodowania poczty IMAP. |
| NTP | 123 | UDP | Brak dekodowania synchronizacji czasu. |
| SNMP | 161 (zapytania), 162 (pułapki) | UDP | Brak dekodowania komunikatów SNMP. |
| SMB | 445; starsze NetBIOS: 137–139 | TCP/UDP zależnie od usługi | Brak dekodowania SMB/NetBIOS. |
| RDP | 3389 | Zwykle TCP; możliwe UDP | Brak dekodowania RDP. |
| LDAP / LDAPS | 389 / 636 | TCP/UDP zależnie od użycia | Brak dekodowania LDAP. |
| SIP | 5060; TLS zwykle 5061 | TCP lub UDP | Brak dekodowania sygnalizacji SIP. |
| MQTT / MQTT over TLS | 1883 / 8883 | TCP | Brak dekodowania MQTT. |
| MySQL | 3306 | TCP | Brak dekodowania MySQL. |
| PostgreSQL | 5432 | TCP | Brak dekodowania PostgreSQL. |
| Redis | 6379 | TCP | Brak dekodowania Redis. |

Lista jest praktycznym zestawieniem często spotykanych usług, nie pełnym
rejestrem protokołów. Usługi mogą używać niestandardowych portów, a porty
mogą być współdzielone przez różne aplikacje. Własne reguły metadanych mogą
filtrować ruch po numerze portu, lecz nie analizują treści tych niedostępnych
protokołów.

## Granice obecnej analizy

- Reguły HTTP obsługują tylko udokumentowany podzbiór reguł Suricata i czytelne
  żądania HTTP/1. Nie odszyfrowują TLS.
- Porty są dostępne dla TCP/UDP. ICMP, ICMPv6 i IGMP nie używają portów TCP/UDP.
- Nieznany numer IP jest zachowywany jako `ip-N`, ale nie oznacza pełnej
  interpretacji właściwego protokołu.
- Widoczność zależy od tego, jakie pakiety znalazły się w pliku PCAP lub
  autoryzowanym przechwyceniu. Alert i numer portu same w sobie nie potwierdzają
  rodzaju usługi ani kompromitacji.
