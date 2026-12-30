# Różnice względem oryginału

Nowe pole `DynamicIPs` w `[Peer]`, zapisywane jak `AllowedIPs`. Host może przez
BGP EVPN ogłosić, że maszyna z tego zakresu działa u niego. Jej adres trafia
wtedy do jego `AllowedIPs`. Zakresy mogą się powtarzać między peerami.

```ini
[Peer]
PublicKey = ...
AllowedIPs = 100.64.0.1/32     # pierwszy pojedynczy adres IPv4 to adres BGP hosta
DynamicIPs = 10.10.0.0/16
Endpoint = waw.example.com:51820
```

Cała logika jest w `Sources/WireGuardKitGo/evpn`. Bez `DynamicIPs` BGP się nie uruchamia.

## Bezpieczeństwo

- Klient tylko słucha: niczego nie ogłasza i nie przyjmuje połączeń.
- Host ogłasza wyłącznie własne maszyny, w swoim zakresie. Trasy przekazane za
  inne hosty są odrzucane, więc route reflector nie jest obsługiwany.
- Pojedynczych adresów z `AllowedIPs` BGP nie zmieni. Tam wpisz najważniejsze maszyny.
- Pakiet z zakresu bez znanej trasy jest odrzucany w tunelu.
- Hosty ze wspólnym zakresem mogą przejąć sobie adresy, a podszywająca się VM razem
  z nimi. Włącz na hostach filtr IP i MAC.

FRR na hoście (klienci `100.64.0.0/24`):

```
router bgp 65000
 neighbor CLIENTS peer-group
 neighbor CLIENTS remote-as 65000
 neighbor CLIENTS passive
 bgp listen range 100.64.0.0/24 peer-group CLIENTS
 address-family l2vpn evpn
  neighbor CLIENTS activate
  neighbor CLIENTS route-map DENY in
 exit-address-family
route-map DENY deny 10
```

## Mac bez Xcode i konta Apple Developer

```
cd Sources/WireGuardKitGo
go build -o wg-evpn ./evpn/wg-evpn
sudo ./wg-evpn plik.conf
```

Działa do Ctrl-C, potem znika razem z adresami i trasami. `sudo wg show` pokazuje,
do którego hosta należy teraz adres maszyny. `PublicKey` musi być pierwszym polem
w `[Peer]`, `DNS` jest pomijany, a zakres nie może obejmować adresu `Endpoint`
(więc `0.0.0.0/0` odpada).

## Aktualizacja z oryginału

```
git remote add upstream https://github.com/WireGuard/wireguard-apple.git
git fetch upstream && git merge upstream/master
```

Przy konflikcie w `go.mod` lub `go.sum` weź nowszą wersję i uruchom `go mod tidy`.
