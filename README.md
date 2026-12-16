# 🍞 Toaster Security

Nadzor dostopov do NAS-a in zaznavanje varnostnih groženj (neznani uporabniki, brute-force,
dostopi od zunaj, ransomware, množični prenosi, admin prijave z novih naslovov ...).

## Kako deluje

```
 NAS (Synology) ──syslog──▶ ZBIRALNIK (Docker na NAS-u, teče 24/7)
                              ├─ parserji  → normalizirani dogodki → SQLite
                              ├─ pravila (config/rules.json) → alarmi
                              ├─ obvestila: ntfy (telefon), Teams/Slack webhook
                              └─ API + nadzorna plošča (:8765)
                                        ▲
         Tailscale / domače omrežje     │
   ┌────────────────┬───────────────────┤
 Namizna app      Namizna app        Telefon (ntfy)
 (workstation)    (Majdin laptop)
```

- **Zbiralnik** je edini, ki nadzoruje. Teče na NAS-u, zato nadzor deluje tudi, ko so vsi računalniki ugasnjeni.
- **Namizna aplikacija** (`desktop/`) je samo okno na zbiralnik in prikazuje Windows obvestila.
- **Na poti (morje)**: Tailscale poveže laptop/workstation z NAS-om, kot da bi bila doma. Na internet ni odprtih nobenih vrat.

Brez zunanjih odvisnosti, samo Node.js ≥ 22.13 (vgrajen SQLite).

## Hitri preizkus na tem računalniku

```powershell
npm test                          # testi parserjev in pravil
npm start                         # zbiralnik (syslog :514, nadzorna plošča http://127.0.0.1:8765)
npm run simulate -- all 514       # v drugem terminalu: lažni napadi
```

## Postavitev v produkcijo

### 1. Tailscale (oddaljen dostop brez odpiranja vrat)
1. Ustvari račun na tailscale.com (brezplačno za osebno rabo).
2. Na NAS-u: Package Center → **Tailscale** → namesti in prijavi.
3. Na workstation in Majdin laptop namesti Tailscale za Windows, na telefon tudi.
4. Zapiši si Tailscale IP NAS-a (100.x.y.z).
5. **Izklopi QuickConnect in port forwarding na routerju**, če ju ne rabita več.

### 2. Zbiralnik na NAS (Container Manager)
1. Kopiraj mapo projekta na NAS, npr. `/docker/toaster-security`.
2. Ustvari `config/config.local.json` (ni v gitu, ker vsebuje skrivnosti):
   ```json
   {
     "syslog": { "udpPort": 5514, "tcpPort": 5514, "allowedSources": ["127.0.0.1"] },
     "api": { "host": "0.0.0.0", "token": "<DOLG NAKLJUČNI NIZ>" },
     "alerts": { "ntfyUrl": "https://ntfy.sh/<naključno-ime-teme>" }
   }
   ```
   Žeton generiraš npr. z `node -e "console.log(require('crypto').randomBytes(32).toString('base64url'))"`.
3. Container Manager → Projekt → Ustvari → izberi mapo (uporabi `docker-compose.yml`).
4. Mapa `data/` mora biti zapisljiva za uporabnika v kontejnerju (uid 1000).

### 3. Pošiljanje dnevnikov z NAS-a
1. **Log Center → Pošiljanje dnevnikov (Log Sending)**: strežnik `127.0.0.1`, vrata `5514`, protokol UDP, format IETF (RFC 5424).
2. **Nadzorna plošča → Datotečne storitve → SMB → Napredno → Omogoči dnevnik prenosov** (in izberi dogodke: branje, pisanje, brisanje, preimenovanje, premik).
3. Varnost: **Nadzorna plošča → Varnost → Račun → Samodejno blokiranje** naj bo vklopljeno.
4. Priporočeno: onemogoči privzeti račun `admin` in vklopi 2FA za Marka.

### 4. Namizna aplikacija (workstation, Majdin laptop ...)
```powershell
cd desktop
npm install
npm start            # zagon za preizkus
npm run dist         # namestitveni program v desktop/dist/
```
Ob prvem zagonu vpišeš naslov zbiralnika (`http://<tailscale-IP-NAS-a>:8765`) in žeton.

### 5. Obvestila na telefon
Namesti aplikacijo **ntfy** (Android/iOS) in se naroči na isto temo kot v `ntfyUrl`.
Ime teme naj bo dolgo in naključno, ker je javni ntfy.sh dostopen vsakomur, ki ime pozna.
Za popolno zasebnost lahko ntfy kasneje poganjata kar na NAS-u.

## Uporabniki in pravila

- Dovoljeni uporabniki in njihove vloge so v `config/config.json` → `users`
  (majda = family, eva = employee, marko = admin). **Preveri, da se imena ujemajo z
  uporabniškimi imeni na NAS-u.**
- Pravila so v `config/rules.json`. Po spremembi ponovno zaženi zbiralnik.
- Pravilo "nov IP" se uči: prvo prijavo uporabnika si zapomni, alarm sproži šele ob naslednjem neznanem IP-ju.

| Pravilo | Kaj zazna |
|---|---|
| `unknown-user-login` | prijava uporabnika, ki ni na seznamu |
| `default-account-use` | uporaba računov admin/root/guest |
| `brute-force` | 5+ neuspelih prijav z istega IP-ja v 5 min |
| `external-login-success`, `external-file-access` | dostop z IP-ja zunaj domačega omrežja/Tailscale |
| `admin-login`, `admin-new-ip` | vsaka admin prijava (dnevnik) + prijava z novega IP-ja |
| `user-new-ip` | Majda/Eva z novega IP-ja |
| `off-hours-login`, `employee-off-hours-files` | aktivnost izven delovnega časa |
| `mass-delete`, `mass-rename`, `ransomware-extension`, `ransom-note` | ransomware / uničevanje podatkov |
| `mass-download` | možna kraja podatkov |
| `nas-blocked-ip` | NAS je sam blokiral napadalca |
| `nas-silent` | NAS ne pošilja dnevnikov (izklop ali prikrivanje) |

## Naročniški projekti (faza 2)

Seznam projektov je v `config/projects.json` (vzorec: `config/projects.example.json`):

```json
[
  { "name": "Klient A", "platform": "webflow", "domains": ["klient-a.si"] },
  { "name": "Klient C", "platform": "hostinger", "domains": ["klient-c.si"], "url": "https://www.klient-c.si" }
]
```

`url` nastavi, kadar stran teče samo na `www.` (glavna domena nima naslova).

| Preverjanje | Pogostost | Alarm |
|---|---|---|
| Dosegljivost (HTTP) | 5 min | stran ne deluje 2 preverjanji zapored (high), spet deluje (low) |
| SSL certifikat | 12 h | ≤ 14 dni (medium), ≤ 3 dni ali neveljaven (high) |
| Registracija domene (RDAP) | 12 h | ≤ 30 dni (medium), ≤ 7 dni (critical). Nekatere končnice (npr. .io) RDAP ne podpirajo |
| DNS | 1 h | sprememba NS/MX/SPF/DMARC (high, možna ugrabitev domene ali pošte), A/AAAA/www (low) |
| Varnostne glave | 5 min | samo prikaz na plošči (HSTS, CSP, X-Frame-Options …) |

Ob prvem zagonu se DNS stanje samo zapomni (brez alarma).

## Preverjanje parserja

Vzorci za Synology (`src/parsers/synology.js`) so narejeni po znanih formatih DSM 7.
**Ko NAS začne pošiljati dnevnike**, odpri nadzorno ploščo in preveri, ali imajo dogodki
pravilno akcijo, uporabnika in IP. Dogodki z akcijo "drugo" niso prepoznani: pošlji
nekaj takih vrstic, da dodamo vzorec.

## Varnostne opombe

- API je privzeto dosegljiv le lokalno. Za dostop z drugih naprav je **obvezen** `api.token`.
- Promet do nadzorne plošče gre po HTTP. Znotraj Tailscale je šifriran (WireGuard), v
  domačem omrežju pa ne. Za HTTPS v LAN-u lahko kasneje dodava Synology reverse proxy.
- Zbiralnik dnevnike samo bere in na NAS-u ničesar ne spreminja.

## Načrt

- [x] Faza 1: NAS: prijave, dostopi, ransomware, admini, namizna app, ntfy
- [x] Faza 2a: strani naročnikov: dosegljivost, SSL, potek domene, DNS, varnostne glave
- [ ] Faza 2b: konektorji: Supabase (RLS, prijave), Vercel (deployi, ekipa), Webflow, Hostinger
- [ ] Faza 3: GeoIP (država IP-ja), ugled IP-ja (AbuseIPDB / CrowdSec), stanje Defenderja na PC-jih
