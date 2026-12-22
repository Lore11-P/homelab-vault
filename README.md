# Homelab Vault

Password vault self-hosted per homelab: minimalista, scritto in Python 3 con la sola libreria standard, con interfaccia web statica, accesso protetto da password maestra e TOTP, pensato per essere usato in LAN o su Tailscale dietro un'allowlist di rete.

Nessun database, nessun framework, nessuna dipendenza esterna: solo `vault_server.py`, alcuni file statici e due file JSON nella directory dati.

## Caratteristiche

- **Autenticazione a due fattori**: password maestra verificata con hash `scrypt` e codice TOTP (SHA1, 6 cifre, 30 secondi).
- **Setup guidato con token monouso**: al primo avvio (o dopo un reset) si imposta la password maestra e si registra l'autenticatore tramite un link di setup contenente un token monouso.
- **Sessioni sicure**: cookie `HttpOnly` e `SameSite=Strict`, con flag `Secure` opzionale (`VAULT_COOKIE_SECURE=1` o `true`), scadenza di 8 ore e sessione vincolata all'IP del client lato server.
- **Rate limit sui tentativi falliti**: dopo 5 tentativi falliti in 10 minuti dallo stesso indirizzo IP il server risponde con `429 Too Many Requests`.
- **Allowlist di rete**: accesso consentito solo dagli indirizzi o dalle reti CIDR IPv4/IPv6 configurate; l'header `X-Forwarded-For` viene ignorato.
- **Header di sicurezza e CSP**: `Content-Security-Policy` restrittiva, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` e `Cache-Control: no-store`.
- **Interfaccia web in italiano**: visualizzazione e copia delle credenziali, raggruppate per categoria. `vault.json` è in sola lettura lato UI: si modifica direttamente sul server.
- **Personalizzazione**: titolo, sigla, etichetta issuer/account TOTP configurabili da variabili d'ambiente.
- **Zero dipendenze esterne**: nessun `pip`, nessun pacchetto di terze parti, solo Python 3.

Cosa **non** fa (per scelta): non cifra `vault.json` a riposo, non gestisce più utenti, non usa un database e non offre funzioni CRUD via web.

## Com'è fatto

- `vault_server.py`: server HTTP basato su `ThreadingHTTPServer` (Python 3 stdlib only, nessun `pip`). Serve i file statici, le API di setup/login/logout e l'elenco delle credenziali.
- `static/`: interfaccia web statica in HTML/CSS/JS vanilla (`app.html`, `login.html`, `setup.html`, i relativi script, `style.css`, `favicon.svg`).
- `auth.json` e `vault.json`: dati persistenti nella directory dati (`VAULT_DATA_DIR`).
- `tests/`: test automatici del progetto (`unittest`, solo stdlib).

Per una descrizione dettagliata dei file vedi [Struttura del repo](#struttura-del-repo).

## Requisiti

- Linux con `systemd`.
- Python 3.10 o superiore, con i soli moduli della libreria standard: non c'è nulla da installare con `pip`.
- `python3` disponibile in `/usr/bin/python3` (è il percorso usato dalla unit systemd).
- Un utente e un gruppo di sistema dedicati (`homelab-vault`).
- Un browser moderno e un'app autenticatore TOTP (SHA1, 6 cifre, 30 secondi).

## Installazione passo-passo (Linux + systemd)

I comandi seguenti vanno eseguiti come utente con privilegi `sudo` dalla root del repository. Gli esempi usano i percorsi predefiniti (`/srv/homelab-vault`, `/etc/homelab-vault.env`, `/etc/systemd/system/homelab-vault.service`).

### 1. Creare utente e gruppo di sistema

```bash
sudo useradd --system --user-group --home-dir /srv/homelab-vault --shell /usr/sbin/nologin homelab-vault
```

Se l'utente o il gruppo `homelab-vault` esistono già, adattare i comandi successivi (oppure usare `useradd` solo se mancante).

### 2. Creare la directory dati con permessi stretti

```bash
sudo install -d -o homelab-vault -g homelab-vault -m 700 /srv/homelab-vault
```

### 3. Copiare applicazione e dati

Copiare `vault_server.py` e la cartella `static/` in `/srv/homelab-vault/`. Copiare `vault.example.json` come `vault.json`, oppure creare il proprio `vault.json` seguendo lo schema dell'esempio. Poi sistemare owner e permessi:

```bash
sudo install -o homelab-vault -g homelab-vault -m 600 vault_server.py /srv/homelab-vault/vault_server.py
sudo cp -r static /srv/homelab-vault/
sudo install -o homelab-vault -g homelab-vault -m 600 vault.example.json /srv/homelab-vault/vault.json
sudo chown -R homelab-vault:homelab-vault /srv/homelab-vault
sudo chmod 700 /srv/homelab-vault
sudo chmod 600 /srv/homelab-vault/vault.json
```

Se si crea `vault.json` manualmente, assicurarsi che sia di proprietà di `homelab-vault:homelab-vault` e con permessi `600`.

### 4. Installare lo script di reset

```bash
sudo install -m 755 homelab-vault-reset /usr/local/sbin/homelab-vault-reset
```

### 5. Configurare le variabili d'ambiente

Copiare l'esempio in `/etc/homelab-vault.env`, modificare i valori (in particolare `VAULT_ALLOWED_NETWORKS` e, se serve, `VAULT_BIND` e `VAULT_PORT`) e proteggere il file:

```bash
sudo install -m 600 -o root -g root homelab-vault.env.example /etc/homelab-vault.env
sudo chmod 600 /etc/homelab-vault.env
```

Modificare `/etc/homelab-vault.env` con l'editor preferito. Tutte le variabili del server vanno in questo file, **non** modificando la unit systemd. L'esempio è **fail-safe**: copiato così com'è ascolta solo su `127.0.0.1` e accetta solo il loopback; per aprirlo a LAN/Tailscale seguire [Utilizzo in LAN / Tailscale](#utilizzo-in-lan--tailscale). Lo script di reset accetta un sottoinsieme di queste variabili (vedi [Reset / recovery](#reset--recovery)). Il file deve restare di proprietà di `root` e non scrivibile da gruppo o altri (lo script di reset rifiuta file con permessi più larghi o symlink).

### 6. Installare la unit systemd

```bash
sudo install -m 644 homelab-vault.service /etc/systemd/system/homelab-vault.service
```

La unit imposta solo `PYTHONUNBUFFERED=1` e carica il file env con `EnvironmentFile=-/etc/homelab-vault.env`: il prefisso `-` rende il file opzionale (se manca, il servizio parte comunque con i default).

> **Nota su `ProtectSystem=strict` e `VAULT_DATA_DIR`**
>
> La unit usa `ProtectSystem=strict` (l'intero filesystem, esclusi i percorsi consentiti, è in sola lettura per il servizio) e consente la scrittura **solo** su `/srv/homelab-vault` tramite `ReadWritePaths=/srv/homelab-vault`.
>
> Se si imposta `VAULT_DATA_DIR` in un'altra directory:
> - aggiungere quella directory a `ReadWritePaths` nella unit, ad esempio `ReadWritePaths=/srv/homelab-vault /var/lib/homelab-vault`;
> - assegnarle owner `homelab-vault:homelab-vault` e permessi `700`;
> - **non** metterla sotto `/home`: la unit usa `ProtectHome=true` e quella directory non sarebbe accessibile.

### 7. Avviare il servizio

```bash
sudo systemctl daemon-reload
sudo systemctl enable homelab-vault
sudo systemctl start homelab-vault
```

### 8. Verificare

```bash
systemctl status homelab-vault
journalctl -u homelab-vault -f
# oppure, per le ultime righe:
journalctl -u homelab-vault -n 50
```

## Configurazione iniziale

Dopo l'installazione `auth.json` non esiste ancora (oppure è stato rigenerato dal reset). Per creare il token di setup e avviare la procedura:

```bash
sudo homelab-vault-reset
```

Lo script ferma il servizio, genera `auth.json` con un `setup_token` monouso, riavvia il servizio e stampa un link del tipo:

```
http://<host>:<porta>/setup?token=...
```

Aprire il link nel browser e:

1. Impostare la **password maestra** (tra 12 e 200 caratteri) e confermarla.
2. Il server mostra il **secret TOTP** (chiave da inserire manualmente nell'app autenticatore; l'API restituisce anche l'URI `otpauth://`): aggiungere l'account all'app autenticatore (SHA1, 6 cifre, 30 secondi).
3. Inserire il codice a 6 cifre generato dall'app per confermare il setup.

Al termine il vault risulta configurato e si accede con password maestra + codice TOTP.

Note importanti:

- Il link di setup contiene un **token monouso**: trattarlo come un segreto, non condividerlo e non incollarlo in chat o log. Dopo la conferma il token viene invalidato.
- Se si usa HTTPS tramite reverse proxy, aprire l'URL HTTPS corrispondente (stesso path `/setup?token=...`).
- Se il link stampato usa un host non raggiungibile (ad esempio perché il bind è `0.0.0.0`/`::` e lo script ha stampato `<server>`), sostituire l'host con l'indirizzo del server.
- `VAULT_TOTP_ISSUER` e `VAULT_TOTP_ACCOUNT` controllano l'etichetta dell'account TOTP mostrata nell'app autenticatore.

## Login e uso

- La pagina di login richiede **password maestra** e **codice a 6 cifre**.
- La sessione dura **8 ore**; il cookie è `HttpOnly` e `SameSite=Strict`, la sessione è vincolata all'IP del client lato server. Con `VAULT_COOKIE_SECURE=1` (o `true`) viene aggiunto il flag `Secure`, da usare con HTTPS/reverse proxy.
- Dopo **5 tentativi falliti in 10 minuti** dallo stesso indirizzo IP il server risponde `429 Too Many Requests`; il conteggio si azzera dopo un accesso riuscito.
- Il pulsante di **logout** invalida la sessione lato server e cancella il cookie.
- Una volta autenticati, l'elenco delle credenziali viene mostrato raggruppato per **categoria**; per ogni voce si possono **mostrare** e **copiare** le credenziali (password o valore indicato da `secretLabel`), con eventuale URL e nota.
- L'interfaccia è in **sola lettura**: per aggiungere, modificare o rimuovere voci si edita `vault.json` direttamente sul server.

## Struttura dati

La directory dati (`VAULT_DATA_DIR`, per default la directory di `vault_server.py`) contiene due file JSON:

- **`auth.json`**: stato del setup (`configured`, `pending`, `setup_token`), hash `scrypt` della password maestra e secret TOTP. Viene creato/rigenerato dallo script di reset con owner `homelab-vault:homelab-vault` e permessi `600`.
- **`vault.json`**: una **lista JSON di oggetti**, una voce per credenziale. I campi gestiti dall'interfaccia (`static/vault.js`) sono:
  - `name` (stringa): nome della voce;
  - `category` (stringa): categoria di raggruppamento (se assente viene mostrata in "Altro");
  - `url` (stringa, opzionale): indirizzo web della voce (resi cliccabili solo se iniziano con `http://` o `https://`);
  - `username` (stringa, opzionale): utente;
  - `password` (stringa, opzionale): password o valore segreto, mostrato mascherato con pulsanti Mostra/Copia;
  - `secretLabel` (stringa, opzionale): etichetta del campo segreto (default `Password`);
  - `note` (stringa, opzionale): nota testuale mostrata sotto la voce.

  Per lo schema di esempio fare riferimento a `vault.example.json`.

Esempio minimo di voce:

```json
[
  {
    "name": "Router di casa",
    "category": "Sistema",
    "url": "http://192.168.1.1",
    "username": "admin",
    "password": "cambiami",
    "note": "Accesso amministratore"
  }
]
```

> **Avviso importante — dati in chiaro**
>
> `vault.json` è memorizzato **in chiaro**: l'applicazione non applica alcuna cifratura a riposo. Anche eventuali backup di `vault.json` sono in chiaro.
>
> - Proteggere owner e permessi: `homelab-vault:homelab-vault`, permessi `600` sul file e `700` sulla directory dati.
> - Non committare mai `vault.json` (né `auth.json`) nel repository.
> - Usare backup **cifrati** e, se possibile, disco cifrato.
> - `auth.json` contiene materiale sensibile (hash della password e secret TOTP): va protetto e salvato con la stessa cura.
> - Il reset rigenera **solo** `auth.json` e non tocca `vault.json`.

## Variabili d'ambiente

Tutte le variabili si configurano in `/etc/homelab-vault.env` (caricato dalla unit systemd).

| Variabile | Default | Descrizione |
| --- | --- | --- |
| `VAULT_BIND` | `127.0.0.1` | Indirizzo IP di ascolto (IPv4 o IPv6, es. `::1` o `::`). Con il default il servizio è raggiungibile solo in locale. |
| `VAULT_PORT` | `8081` | Porta TCP di ascolto (1-65535). |
| `VAULT_DATA_DIR` | directory di `vault_server.py` | Directory dei dati (`auth.json`, `vault.json`); usare un percorso assoluto. Se la si cambia, ricordarsi di aggiornare `ReadWritePaths` nella unit (vedi nota in Installazione). |
| `VAULT_ALLOWED_NETWORKS` | `127.0.0.0/8,::1/128` | Allowlist di reti CIDR separate da virgola (IPv4/IPv6) da cui è consentito l'accesso. Esempio LAN + Tailscale: `127.0.0.0/8,::1/128,192.168.1.0/24,100.64.0.0/10`. Un CIDR non valido produce un errore all'avvio; se la variabile è impostata a stringa vuota l'allowlist è vuota e tutte le richieste ricevono `403` (fail-closed). `X-Forwarded-For` viene ignorato. |
| `VAULT_TITLE` | `Homelab Vault` | Titolo mostrato nell'interfaccia. |
| `VAULT_MARK` | `HV` | Sigla di 2 lettere mostrata come marchio nell'interfaccia. |
| `VAULT_TOTP_ISSUER` | uguale a `VAULT_TITLE` | Issuer dell'account TOTP (etichetta nell'app autenticatore). |
| `VAULT_TOTP_ACCOUNT` | `admin` | Nome dell'account TOTP (etichetta nell'app autenticatore). |
| `VAULT_COOKIE_SECURE` | disattivato | `1` o `true` imposta il flag `Secure` sul cookie di sessione. Usare con HTTPS/reverse proxy. |

Nota: la unit systemd imposta anche `PYTHONUNBUFFERED=1`, così i log del server arrivano subito a `journalctl`. È possibile lasciarlo anche in `/etc/homelab-vault.env` (come nell'esempio), ma è già garantito dalla unit.

## Utilizzo in LAN / Tailscale

Con `VAULT_BIND=127.0.0.1` (default) il servizio ascolta solo in locale: è la configurazione consigliata dietro un reverse proxy locale.

Per raggiungere il vault direttamente dalla LAN e/o dalla tailnet, configurare ad esempio `/etc/homelab-vault.env` così:

```ini
VAULT_BIND=0.0.0.0
VAULT_PORT=8081
VAULT_DATA_DIR=/srv/homelab-vault
VAULT_ALLOWED_NETWORKS=127.0.0.0/8,::1/128,192.168.1.0/24,100.64.0.0/10
VAULT_TITLE=Homelab Vault
VAULT_MARK=HV
VAULT_TOTP_ISSUER=Homelab Vault
VAULT_TOTP_ACCOUNT=admin
VAULT_COOKIE_SECURE=0
PYTHONUNBUFFERED=1
```

- L'allowlist deve includere anche il loopback (`127.0.0.0/8,::1/128`) se si vuole mantenere l'accesso locale o usare un reverse proxy/Tailscale Serve sullo stesso host; senza loopback le richieste da `127.0.0.1` ricevono `403`.
- Sostituire `192.168.1.0/24` con la propria rete LAN e `100.64.0.0/10` con il range Tailscale (o con i CIDR effettivi delle proprie interfacce). `100.64.0.0/10` è il range usato da Tailscale. I CIDR IPv4-mapped IPv6 (es. `::ffff:192.168.1.0/120`) funzionano; gli indirizzi IPv4-mapped vengono confrontati anche come IPv4.
- Gli IP che non rientrano nell'allowlist ricevono `403 Forbidden`.
- In alternativa si può fare bind su un IP specifico (ad esempio l'IP dell'interfaccia Tailscale) con allowlist corrispondente, ad esempio `VAULT_BIND=100.x.y.z` e `VAULT_ALLOWED_NETWORKS=100.64.0.0/10`, evitando di esporre l'ascolto su tutte le interfacce.
- Oltre all'allowlist applicativa, è buona norma limitare l'accesso alla porta con firewall/host trust (ad esempio solo LAN e interfaccia Tailscale).

## Sicurezza e HTTPS

- **HTTP in chiaro non va usato su reti non fidate**: password, codici TOTP e credenziali viaggiano in chiaro.
- Si raccomanda di esporre il vault in **HTTPS** tramite un reverse proxy (nginx, Caddy, Traefik) oppure **Tailscale Serve**, con il server in ascolto su loopback (`VAULT_BIND=127.0.0.1`).
- Con HTTPS impostare `VAULT_COOKIE_SECURE=1` (oppure `true`) così il cookie di sessione ha il flag `Secure`.
- **Attenzione dietro reverse proxy**: `X-Forwarded-For` viene ignorato. Il server vede quindi l'IP del proxy (ad esempio `127.0.0.1`), non quello del client. L'allowlist va pensata di conseguenza (il default `127.0.0.0/8,::1/128` copre un proxy locale) e l'accesso va ristretto sul proxy (autenticazione, binding all'interfaccia giusta, ACL, ecc.). Preferire il bind su loopback con reverse proxy locale.
- L'applicazione **non cifra `vault.json` a riposo**: la riservatezza dei dati dipende da permessi, disco/backup cifrati e sicurezza del server.
- Per modello di minaccia e hardening dettagliato vedi [`SECURITY.md`](SECURITY.md).

## Reset / recovery

Se si perde la password maestra o l'autenticatore, oppure si vuole rigenerare il setup, eseguire sul server come root:

```bash
sudo homelab-vault-reset
```

Lo script:

1. legge `/etc/homelab-vault.env` se esiste (parser semplice `KEY=VALUE`, senza eseguire comandi; il file deve essere di proprietà di `root`, non un symlink e non scrivibile da gruppo/altri);
2. ferma il servizio `homelab-vault`;
3. rigenera `auth.json` in modo atomico con un nuovo `setup_token` (e senza password/TOTP), usando un file temporaneo esclusivo e sicuro contro symlink;
4. riavvia il servizio e stampa il nuovo link `http://<host>:<porta>/setup?token=...`; se qualcosa fallisce dopo lo stop, tenta di riavviare il servizio.

Dettagli:

- `vault.json` **non viene toccato**: le credenziali restano intatte.
- Il setup successivo rigenera anche il **secret TOTP**: bisogna registrare di nuovo l'account nell'app autenticatore.
- Il vecchio setup token non è più valido e il restart azzera le sessioni in memoria (tutte le sessioni attive decadono).
- Lo script richiede accesso root al server.
- La directory dati non può essere un symlink; se esiste già, lo script ne corregge owner (`homelab-vault:homelab-vault`) e permessi (`700`).
- Usa `VAULT_DATA_DIR` (default `/srv/homelab-vault`) e `VAULT_BIND`/`VAULT_PORT` per comporre l'URL. Se il bind è `0.0.0.0` o `::`, prova a ricavare l'host con `hostname -I` o stampa `<server>`: sostituire l'host con quello del server se necessario.
- Con HTTPS/reverse proxy il link stampato è in `http`: sostituire schema e host con l'URL HTTPS del proxy.
- Variabili lette da `/etc/homelab-vault.env` (o dalle variabili d'ambiente del processo): `VAULT_DATA_DIR`, `VAULT_BIND`, `VAULT_PORT`, `VAULT_SERVICE_NAME`, `VAULT_SERVICE_USER`, `VAULT_SERVICE_GROUP` (default: `homelab-vault` per nome servizio, utente e gruppo; `/srv/homelab-vault`, `127.0.0.1`, `8081` per gli altri). `VAULT_ENV_FILE` (default `/etc/homelab-vault.env`) può essere passato solo come variabile d'ambiente per indicare un file di configurazione diverso.

## Struttura del repo

```text
.
├── .github/workflows/tests.yml  # CI: test, py_compile, bash -n, systemd-analyze
├── .gitignore
├── README.md
├── LICENSE
├── SECURITY.md
├── vault_server.py
├── homelab-vault.service
├── homelab-vault.env.example
├── homelab-vault-reset
├── vault.example.json
├── static/
│   ├── app.html
│   ├── favicon.svg
│   ├── login.html
│   ├── login.js
│   ├── setup.html
│   ├── setup.js
│   ├── style.css
│   └── vault.js
└── tests/
    ├── test_access.py
    ├── test_reset.py
    └── test_vault.py
```

## Test

Dalla root del repository:

```bash
python3 -m unittest discover -s tests -v
```

I test usano solo la libreria standard e non richiedono root né systemd: `tests/test_access.py` copre il parsing dell'allowlist e il controllo IP; `tests/test_vault.py` copre hashing password, TOTP, flusso HTTP completo (setup, conferma, login, sessione, logout, rate limit, file corrotti, validazione dati, richieste concorrenti e keep-alive, IPv6); `tests/test_reset.py` verifica il parser sicuro, la scrittura atomica di `auth.json` contro symlink e l'integrazione di `main` con trap di riavvio del servizio. La CI in `.github/workflows/tests.yml` esegue gli stessi test (più `py_compile`, `bash -n`, validazione JSON e `systemd-analyze verify`) su ogni push e pull request.

## Licenza

Rilasciato sotto licenza **MIT** — vedi il file [`LICENSE`](LICENSE). Copyright (c) 2026 Homelab Vault contributors.
