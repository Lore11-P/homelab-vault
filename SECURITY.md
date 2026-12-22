# Sicurezza di Homelab Vault

Homelab Vault è un **promemoria di password (password reference) per un homelab**: un'applicazione web leggera, con un solo amministratore e un archivio JSON locale. Non è un password manager cifrato come Bitwarden o KeePass: non cifra i segreti a riposo e non offre account multipli né recupero self-service. Questo documento descrive che cosa l'app protegge davvero, quali rischi restano a carico di chi la distribuisce e come ridurli.

## 1. Modello di minaccia

### Cosa protegge

- **Accesso occasionale o non autorizzato all'interfaccia** su LAN o tailnet: senza password maestra e codice TOTP validi non è possibile ottenere una sessione né leggere `/api/secrets`.
- **Filtro di rete applicativo**: le richieste provenienti da IP non inclusi in `VAULT_ALLOWED_NETWORKS` vengono rifiutate con `403`, prima di qualunque verifica delle credenziali, per i metodi gestiti (GET, HEAD e POST). I metodi `PUT`, `DELETE`, `PATCH`, `OPTIONS`, `TRACE` e `CONNECT` ricevono `405` con gli header di sicurezza e chiusura della connessione; metodi sconosciuti o richieste malformate possono ricevere le risposte predefinite della libreria HTTP standard (`501`/`400`) senza gli header applicativi, ma non raggiungono alcuna logica del vault.
- **Password maestra non salvata in chiaro**: in `auth.json` finisce solo un hash scrypt con salt casuale, non la password.
- **Tentativi online contro un singolo IP**: dopo 5 fallimenti in 10 minuti l'IP viene bloccato temporaneamente (login, setup e conferma setup).
- **Sessioni difficili da indovinare**: token casuali da 256 bit, cookie `HttpOnly` e `SameSite=Strict`, scadenza assoluta di 8 ore, legame con l'IP della connessione TCP.
- **Misure di mitigazione contro XSS e framing**: CSP restrittiva, script e stili solo same-origin, rendering dei dati con `textContent`, header `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer` e `Cache-Control: no-store`.
- **Setup iniziale non libero**: senza il token di setup generato dallo script di reset (invalidato alla conferma) non si può configurare il vault.

### Cosa non protegge

- **Intercettazione o manomissione del traffico**: il server parla HTTP in chiaro. Senza TLS o un tunnel cifrato, password, codici TOTP, cookie, token di setup e l'intero contenuto del vault sono visibili a chi controlla la rete.
- **Compromissione dell'host**: chi ottiene accesso come utente del servizio o come root può leggere `vault.json` e `auth.json`, spiare la memoria del processo, modificare il codice o disattivare i controlli. In quel caso la sicurezza del vault è compromessa.
- **Furto di disco, snapshot o backup**: `vault.json` è in chiaro e i backup non sono cifrati dall'app; chi li ottiene legge tutti i segreti senza bisogno di password o TOTP.
- **Attacchi offline alla password**: se `auth.json` viene letto, l'hash scrypt può essere attaccato offline; una password debole o riutilizzata altrove è a rischio.
- **Compromissione del browser**: dopo il login l'intero vault viene scaricato in chiaro dal browser; malware, estensioni ostili o un XSS non mitigato possono leggere l'intero contenuto in memoria, incluse le password non ancora rivelate.
- **Attacchi distribuiti o denial of service**: il rate limit è solo per IP e in memoria; molti IP diversi possono aggirarlo, mentre richieste concorrenti o numerose connessioni possono saturare il servizio.
- **Recupero, integrità e audit**: non ci sono backup automatici, versionamento, log di sicurezza, ruoli o recupero del 2FA. Se il file del vault viene perso o corrotto, i dati sono persi.

### Confini di fiducia

Il perimetro comprende il browser dell'amministratore, la rete (eventualmente un reverse proxy o Tailscale), il processo Python e la directory dati con i suoi backup. L'app si assume che host, sistema operativo, file dati e canale di rete siano protetti da misure esterne; non è progettata per resistere a un amministratore ostile o a un host già compromesso.

## 2. Autenticazione e sessione

### Password maestra

- Lunghezza obbligatoria tra 12 e 200 caratteri; non ci sono regole di composizione né un misuratore di robustezza.
- Hash con **scrypt** (`n=32768`, `r=8`, `p=1`), salt casuale di 16 byte, derivazione di 32 byte e `maxmem` di 64 MiB. I parametri sono salvati nel record e usati per la verifica.
- La verifica usa un confronto in tempo costante (`hmac.compare_digest`). Il login restituisce un errore generico, senza distinguere tra password errata e codice TOTP errato.

### TOTP (secondo fattore)

- Segreto casuale di 20 byte (160 bit), codificato in Base32 e mostrato durante il setup.
- **TOTP basato su HMAC-SHA1, 6 cifre, periodo 30 s**, con finestra di accettazione di ±1 passo (accetta i codici del passo precedente, corrente e successivo). È richiesta una buona sincronizzazione dell'orologio del server e del dispositivo.
- Il confronto del codice è in tempo costante e accetta solo 6 cifre ASCII. Un segreto TOTP mancante, vuoto o malformato in `auth.json` fa fallire la verifica (fail-closed). Non viene tenuta traccia dei codici già usati: lo stesso codice può essere riutilizzato nella sua finestra di validità.
- Non esistono codici di backup o codici di recupero. Se si perde l'autenticatore, l'unico recupero è eseguire lo script di reset dal server.
- I metadati dell'URI `otpauth` restituito dal setup sono configurabili con `VAULT_TOTP_ISSUER` e `VAULT_TOTP_ACCOUNT`; il segreto TOTP è salvato in chiaro in `auth.json`. Il setup mostra la chiave Base32, non un QR code.

### Rate limit

- **5 fallimenti in 600 secondi per IP** (finestra scorrevole), applicati a login, setup e conferma setup. Superata la soglia le richieste ricevono `429`.
- Il tentativo viene prenotato atomicamente prima della verifica, quindi richieste parallele dallo stesso IP non possono superare la soglia. I contatori sono in memoria, si azzerano dopo un'operazione riuscita e si perdono al riavvio del servizio. Non c'è un limite globale né una protezione da attacchi distribuiti.
- L'IP usato è quello della connessione TCP; `X-Forwarded-For` viene ignorato. Con il default `127.0.0.0/8` un utente locale può usare più indirizzi `127.0.0.x` per ottenere contatori separati.

### Sessione

- Al login viene creato un token casuale da 256 bit (`secrets.token_urlsafe(32)`), conservato in memoria con scadenza assoluta di 8 ore e IP associato. Non c'è rinnovo automatico né timeout di inattività.
- Cookie `vault_session`: `Path=/`, `HttpOnly`, `SameSite=Strict`, `Max-Age=28800`; il flag `Secure` viene aggiunto solo se `VAULT_COOKIE_SECURE` è `1` o `true`.
- La sessione è valida solo se token, scadenza, IP coincidono e `auth.json` risulta ancora configurato. Un cambio di IP richiede un nuovo login; sono ammesse più sessioni contemporanee. Un tentativo di accesso da IP diverso con un token valido non elimina la sessione legittima.
- Il logout elimina solo la sessione corrente. Riavvio del servizio e script di reset invalidano tutte le sessioni; non esiste una schermata per revocare singole sessioni.
- Le API che ricevono dati richiedono un oggetto JSON con corpo massimo di 8 KiB; il `Content-Type` non viene verificato. `Content-Length` deve essere un singolo intero decimale valido; `Transfer-Encoding`, valori duplicati o non validi e corpi oltre 8 KiB causano la chiusura della connessione. Le risposte di rifiuto anticipate (per esempio `403`, `409`, `429`) chiudono la connessione per evitare disallineamenti keep-alive. Le risorse raggiungibili senza sessione sono: login (`/api/login`), asset statici, `/setup` (solo se il vault non è configurato) e API di setup (con token valido), `/api/session` (stato minimo) e `/api/logout` (rimuove solo l'eventuale sessione corrente). `/` e `/api/secrets` richiedono una sessione valida per mostrare il vault.

### Setup, reset e header

- Il token di setup è generato dallo script `homelab-vault-reset` (24 byte casuali, 192 bit), confrontato in tempo costante e cancellato alla conferma del setup. Fino alla conferma resta valido e non ha scadenza temporale; chi lo possiede può impostare password e TOTP. Va trattato come un segreto e il setup va completato subito. Dopo il primo passo il vault resta in stato `pending` e un nuovo `/api/setup` riceve `409`: se il setup viene abbandonato occorre eseguire un reset.
- Lo script di reset (`sudo`, richiede root) ferma il servizio, rigenera `auth.json` con un nuovo token in modo atomico (file temporaneo esclusivo `0600`, nessun symlink seguito), riavvia il servizio e stampa il link di setup; se qualcosa fallisce dopo lo stop tenta di riavviare il servizio. Invalida password, TOTP e sessioni, ma **non cancella né modifica `vault.json`**. Rifiuta file di configurazione symlink, di proprietà diversa da root o scrivibili da gruppo/altri; imposta `PATH` a percorsi di sistema e esegue il Python embedded con `-I`. La directory dati non può essere un symlink e, se esiste, viene normalizzata a owner del servizio e permessi `700`.
- Le risposte gestite dall'app includono `CSP` (`default-src 'none'`, `script-src 'self'`, `style-src 'self'`, `connect-src 'self'`, `img-src 'self' data:`, `form-action 'self'`, `frame-ancestors 'none'`, `base-uri 'none'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer` e `Cache-Control: no-store`. Gli errori generati direttamente dalla libreria HTTP standard (per esempio metodi sconosciuti o richieste malformate) non passano da questo percorso. Ogni connessione ha un timeout socket di 15 secondi.

## 3. Trasporto: HTTP in chiaro

Il server Python parla esclusivamente **HTTP/1.1 in chiaro** e non integra TLS. Di default, quindi, password maestra, codice TOTP, cookie di sessione, token di setup e risposta di `/api/secrets` attraversano la rete senza cifratura. Su una LAN condivisa o una Wi-Fi non fidata questo consente sniffing, session hijacking e furto dell'intero vault; anche il token di setup nell'URL può finire nella cronologia del browser o nei log.

Per un uso reale:

- Mettere davanti al vault un **reverse proxy TLS** (Caddy o nginx) con certificato valido, oppure usare **Tailscale Serve**, che termina HTTPS e inoltra al servizio locale. Non usare Tailscale Funnel né port forwarding verso Internet.
- Con HTTPS attivo impostare **`VAULT_COOKIE_SECURE=1`** (oppure `true`), così il cookie riceve il flag `Secure`. Se lo si attiva su un accesso HTTP in chiaro (per esempio tramite IP LAN), il browser non invierà il cookie e il login non funzionerà.
- Configurare HSTS e la disabilitazione dei protocolli obsoleti sul reverse proxy. Il token di setup in query string non dovrebbe essere registrato nei log del proxy.
- **Attenzione al reverse proxy in locale**: se il proxy gira sullo stesso host e inoltra a `127.0.0.1:8081`, il server vede come IP client sempre `127.0.0.1`. Di conseguenza:
  - l'allowlist `VAULT_ALLOWED_NETWORKS` deve includere il loopback, ma non distingue più i client reali: l'accesso va filtrato dal proxy, dal firewall o dagli ACL della tailnet;
  - il rate limit diventa un unico contatore condiviso da tutti i client: un attaccante può bloccare temporaneamente anche gli altri;
  - il legame della sessione all'IP non separa i client dietro lo stesso proxy. Un cookie rubato è utilizzabile da chiunque raggiunga il proxy.
- In alternativa, un tunnel WireGuard/Tailscale diretto cifra il trasporto a livello di rete, ma il server continua a parlare HTTP: usare comunque TLS quando possibile e non esporre mai il servizio su Internet.

## 4. Controllo degli accessi di rete

Il server ascolta di default su **`127.0.0.1:8081`** (`VAULT_BIND`, `VAULT_PORT`). `VAULT_BIND` accetta indirizzi IPv4 e IPv6 (per esempio `::1` o `::`); il server seleziona la famiglia del socket in base all'indirizzo. La variabile **`VAULT_ALLOWED_NETWORKS`** accetta CIDR separati da virgola; il valore predefinito è `127.0.0.0/8,::1/128` (solo loopback). Se impostata a stringa vuota l'allowlist è vuota e ogni richiesta viene rifiutata (fail-closed); un CIDR non valido blocca l'avvio. Per esempio, per LAN e Tailscale diretto si può usare `127.0.0.0/8,::1/128,192.168.1.0/24,100.64.0.0/10`. Per l'accesso da LAN o tailnet servono quindi sia un bind sull'interfaccia corretta sia la rete in `VAULT_ALLOWED_NETWORKS`. Gli indirizzi IPv4-mapped IPv6 vengono confrontati anche come IPv4; un CIDR IPv4-mapped (`::ffff:192.168.1.0/120`) è supportato.

- L'IP del client è ricavato **solo dall'indirizzo della connessione TCP**; header come `X-Forwarded-For` sono ignorati. Le richieste da reti non consentite ricevono `403`.
- L'allowlist è un controllo applicativo, **non un firewall**: il socket accetta comunque connessioni TCP e solo dopo risponde `403`. Non offre filtro L3/L4, limitazione delle connessioni, mTLS o protezione da SYN flood.
- Per questo serve un firewall dell'host (nftables/ufw) con policy inbound predefinita di rifiuto, che consenta la porta solo dalle interfacce o sottoreti necessarie. Se il servizio è pubblicato su `0.0.0.0` o su una LAN, il firewall è indispensabile.
- Per **Tailscale diretto** includere esplicitamente `100.64.0.0/10` (e l'eventuale rete IPv6 della tailnet) in `VAULT_ALLOWED_NETWORKS`, oltre a impostare un bind coerente. Limitare l'accesso con gli ACL della tailnet; preferire Tailscale Serve con HTTPS se non si vuole gestire TLS.
- Se il vault è raggiungibile solo tramite reverse proxy locale, tenere `VAULT_BIND=127.0.0.1` e lasciare che sia il proxy a gestire TLS e autorizzazione.

Configurazione di sicurezza rilevante:

| Variabile | Default | Effetto |
|---|---|---|
| `VAULT_BIND` | `127.0.0.1` | Indirizzo di ascolto del server |
| `VAULT_PORT` | `8081` | Porta HTTP |
| `VAULT_ALLOWED_NETWORKS` | `127.0.0.0/8,::1/128` | CIDR ammessi, separati da virgola; l'IP è quello TCP; vuoto = nessun accesso |
| `VAULT_COOKIE_SECURE` | disattivo | `1` o `true` aggiunge il flag `Secure` al cookie (richiede HTTPS) |
| `VAULT_DATA_DIR` | directory dello script | Posizione di `auth.json` e `vault.json` |
| `VAULT_TITLE`, `VAULT_MARK` | predefiniti dell'app | Personalizzano titolo e marchio dell'interfaccia |
| `VAULT_TOTP_ISSUER`, `VAULT_TOTP_ACCOUNT` | predefiniti dell'app | Personalizzano le etichette dell'URI `otpauth://` |

`VAULT_TITLE`, `VAULT_MARK`, `VAULT_TOTP_ISSUER` e `VAULT_TOTP_ACCOUNT` non cambiano i controlli di sicurezza.

## 5. Dati a riposo e backup

- **`vault.json` è JSON in chiaro**: nomi, URL, utenti, password e note sono leggibili da chiunque acceda al file. Non c'è cifratura a riposo.
- **`auth.json` contiene l'hash scrypt della password, il relativo salt e il segreto TOTP in chiaro**, oltre a flag e token di setup quando presente. Chi legge `auth.json` può generare codici TOTP e tentare un attacco offline all'hash scrypt.
- I file dati devono avere permessi **`0600`**: `auth.json` viene scritto in modo atomico con file temporaneo esclusivo, permessi `0600` e rename, sotto un lock che serializza setup e conferma; `vault.json`, che il server legge soltanto, va creato e mantenuto `0600` dall'amministratore. Lo script di reset usa lo stesso schema (file temporaneo esclusivo, `fchown`/`fchmod` sul descrittore, rename) e non segue symlink. La directory dati va mantenuta **`0700`** e posseduta dall'utente dedicato del servizio. La unit systemd usa `UMask=0077`. I permessi proteggono da altri utenti non privilegiati dell'host, non da root, dal processo stesso o da chi accede ai backup. File `auth.json` o `vault.json` mancanti, illeggibili o con JSON non valido vengono gestiti come stato non configurato/errore senza terminare il servizio.
- **I backup non sono cifrati dall'app**: copie di `vault.json` e `auth.json` in tar, rsync, snapshot, VM o cloud conservano gli stessi rischi. Usare backup cifrati (per esempio age, GnuPG, restic o borg), con permessi ristretti, su supporti separati e possibilmente offline. Ridurre le copie, proteggere le chiavi di backup e provare periodicamente il ripristino.
- Dopo un'esposizione di backup o file dati, considerare compromessi tutti i segreti contenuti nel vault, il segreto TOTP e l'hash della password: cambiare le credenziali archiviate, ruotare il TOTP con un reset e, se la password maestra era debole o riutilizzata, cambiarla ovunque.
- Anche la memoria del processo contiene password maestra durante il login, segreto TOTP e segreti del vault. Disco non cifrato (per esempio LUKS assente) o dump di memoria/swap possono esporli in caso di furto fisico o compromissione dell'host.

## 6. Limitazioni note

- **Amministratore singolo**: un'unica coppia password/TOTP accede a tutti i segreti; non ci sono utenti, ruoli, permessi per singola voce o separazione dei compiti.
- **Nessuna cifratura a riposo**: né del vault né del segreto TOTP; la sicurezza dei dati dipende da permessi, host e backup.
- **Nessun audit log applicativo**: il server non registra login falliti/riusciti, accessi a `/api/secrets`, logout o errori applicativi; eventuali eccezioni non gestite possono finire sul journal systemd come traceback non strutturati. Eventuali log di firewall o reverse proxy vanno gestiti con attenzione perché possono contenere URL o token di setup.
- **Nessuna UI per cambio password o rotazione TOTP**: l'unico percorso supportato è lo script di reset, che richiede accesso all'host e obbliga a rifare il setup; `vault.json` resta invariato.
- **Sessioni e rate limit in memoria**: si perdono al riavvio. Un riavvio invalida tutte le sessioni (utile in caso di sospetto) ma azzera anche i contatori dei tentativi falliti.
- **Reset script**: chi può eseguirlo (root sull'host) può sostituire le credenziali e assumere il controllo del vault; non è una funzione di sicurezza contro un host compromesso. Non cancella i segreti e non esegue backup né rollback automatici.
- **Nessun codice di backup per il 2FA**: la perdita dell'autenticatore richiede un reset dall'host.
- **Riuso del codice TOTP**: un codice resta accettabile fino a circa 90 secondi attraverso i confini dei passi e non c'è tracciamento dei codici già usati.
- **Nessuna protezione completa da DoS**: ogni connessione ha un timeout socket di 15 secondi, ma il server crea un thread per connessione senza un limite massimo; connessioni multiple o richieste concorrenti possono comunque saturare il servizio, e il rate limit per IP è aggirabile con più sorgenti o, in locale, con più indirizzi `127.0.0.x`.
- **Rate limit in memoria**: la prenotazione dei tentativi è atomica e il conteggio si azzera dopo un successo, ma la mappa degli IP viene compattata solo oltre 4096 voci e si perde al riavvio.
- **Nessun token CSRF dedicato**: ci si affida a `SameSite=Strict`; non c'è un token CSRF né un controllo esplicito dell'header `Origin`. Un form cross-site può comunque causare il logout forzato (cancellazione del cookie e re-login), senza esporre dati.
- **Nessuna integrità o versione dei dati**: `vault.json` è un file locale sul server e non esiste una UI o API per modificarlo; errori, corruzioni o modifiche non autorizzate non vengono rilevati dall'app.
- **Dipendenza dall'host e dal browser**: root, malware, estensioni, un browser compromesso o un reverse proxy mal configurato aggirano le protezioni dell'app.

## 7. Hardening consigliato per il deploy

1. **Servizio systemd incluso**: eseguirlo con l'utente e il gruppo dedicati `homelab-vault` (non root), con `NoNewPrivileges`, `PrivateTmp`, `PrivateDevices`, `ProtectSystem=strict`, `ProtectHome`, `ProtectKernelTunables`, `ProtectKernelModules`, `ProtectKernelLogs`, `ProtectControlGroups`, `ProtectClock`, `ProtectHostname`, `ProtectProc=invisible`, `RestrictAddressFamilies=AF_INET AF_INET6`, `RestrictNamespaces`, `RestrictRealtime`, `RestrictSUIDSGID`, `LockPersonality`, `CapabilityBoundingSet=` vuoto, `SystemCallFilter=@system-service`, `UMask=0077` e `ReadWritePaths` limitato alla directory necessaria. Verificare che eventuali override di `VAULT_BIND` corrispondano all'interfaccia voluta e non lascino `0.0.0.0` o `::` senza firewall. Se codice e dati condividono la stessa directory, valutare di separarli; il server supporta IPv4 e IPv6 e la unit consente entrambe le famiglie.
2. **Directory e permessi**: directory dati posseduta da `homelab-vault`, permessi `0700`; `vault.json` e `auth.json` `0600`. Tenere la directory fuori da percorsi condivisi o sincronizzati senza cifratura. Se si cambia `VAULT_DATA_DIR`, aggiungerla a `ReadWritePaths` e verificare che anche lo script di reset usi la stessa directory; tenere comunque i dati fuori da `/home`, `/root` e `/run/user`, resi inaccessibili da `ProtectHome=true` (in alternativa, disattivare `ProtectHome` o spostare i dati).
3. **Niente Internet**: nessun port forwarding, nessuna regola firewall pubblica, nessun Tailscale Funnel. Accesso solo da localhost, LAN fidata o tailnet con ACL. Preferire VPN/tailnet o reverse proxy TLS su loopback.
4. **TLS e cookie**: Caddy/nginx o Tailscale Serve davanti a `127.0.0.1:8081`, certificato valido, HSTS lato proxy, `VAULT_COOKIE_SECURE=1`. Il proxy deve essere l'unico punto di ingresso e applicare l'eventuale controllo accessi: con il proxy sullo stesso host, il backend vede solo `127.0.0.1` come IP client.
5. **Firewall L3/L4**: policy default deny in ingresso; consentire la porta del vault solo dalle interfacce/sottoreti necessarie, oppure tenerla chiusa e raggiungerla solo dal proxy locale. Registrare e monitorare i tentativi di connessione.
6. **Setup e token**: eseguire il setup da localhost o via HTTPS, completarlo subito, non condividere il link con il token e non incollarlo in chat o log. Dopo la conferma il token viene invalidato.
7. **Backup cifrati e testati**: cifratura autenticata lato client, chiavi conservate separatamente, copie offline, verifica periodica del ripristino. Trattare ogni backup come un potenziale dump completo del vault.
8. **Sicurezza dell'host**: aggiornamenti di sistema, disco cifrato (per esempio LUKS) per server, laptop o supporti rimovibili, SSH con chiavi e accesso sudo minimo, nessun altro servizio non necessario sull'host, malware/EDR dove opportuno. Considerare l'host del vault come un componente critico.
9. **Igiene dei segreti**: password uniche e robuste, rotazione pianificata, revoca immediata presso i servizi interessati se si sospetta un accesso. Il vault non crittografa nulla: la sua utilità è ricordare credenziali forti, non compensarne di deboli.
10. **Verifica periodica**: controllare permessi di file e directory, configurazione di bind/allowlist/firewall, log del proxy (senza token), stato del 2FA e integrità dei backup.

## 8. Segnalazione di vulnerabilità

Per segnalare una vulnerabilità aprire un report privato tramite la funzione **GitHub Security Advisories → Report a vulnerability** del repository (Private Vulnerability Reporting). Se non è disponibile, aprire una issue pubblica senza dettagli sfruttabili chiedendo al manutentore un canale privato. Non pubblicare issue con dettagli sfruttabili prima che il problema sia stato corretto.

Nel report includere una descrizione del problema, l'impatto, i passi di riproduzione, la versione o il commit interessato e, se utile, una proposta di correzione. Non allegare `vault.json`, `auth.json`, password, codici TOTP, token di setup o altri segreti reali; oscurare i dati sensibili in log e screenshot. Non è dichiarato alcun programma di bug bounty né un tempo di risposta garantito: la gestione è best effort.
