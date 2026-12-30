# Różnice względem oryginału

Jedno nowe pole w `[Peer]`: `EVPNAllowedRoutes`. Host, który je ma, może przez
BGP EVPN ogłosić, że maszyna z tego zakresu działa u niego. Jej adres trafia
wtedy do `AllowedIPs` tego hosta. Zakresy mogą się powtarzać między peerami.

```ini
[Peer]
PublicKey = ...
Endpoint = waw.example.com:51820
AllowedIPs = 100.64.0.1/32            # adres hosta w tunelu, zarazem adres sesji BGP
EVPNAllowedRoutes = 10.10.0.0/16
```

Bez tego pola aplikacja działa jak oryginał. Osobny commit podnosi `wireguard-go`.

## Zasady bezpieczeństwa

- Klient tylko słucha: niczego nie ogłasza i nie przyjmuje połączeń.
- Host może ogłosić wyłącznie maszyny działające u niego, w swoim zakresie.
  Trasy przekazane w imieniu innych hostów są odrzucane, więc route reflector
  nie jest obsługiwany: sesja jest z każdym hostem osobno.
- Adresów wpisanych w `AllowedIPs` BGP nie zmieni. Najważniejsze maszyny wpisz tam na stałe.
- Pakiet z zakresu EVPN bez znanej trasy jest odrzucany w tunelu.
- Po utracie sesji trasy są utrzymywane przez 5 minut.

Hosty ze wspólnym zakresem mogą przejąć sobie nawzajem adresy; wymaga tego migracja.
Maszyna podszywająca się pod cudzy adres może zrobić to samo, więc włącz na hostach
filtr IP i MAC. Od klientów odrzucaj wszystkie trasy BGP i ustaw im `AllowedIPs` na ich `/32`.
Przykład konfiguracji FRR: `Sources/WireGuardKitGo/evpn/testlab/lab.sh`.

Pole nie jest widoczne w formularzu edycji na iOS, a zapis zmienionego peera je usuwa.
