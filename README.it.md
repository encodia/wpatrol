# wpatrol

[![CI](https://github.com/encodia/wpatrol/actions/workflows/ci.yml/badge.svg)](https://github.com/encodia/wpatrol/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/encodia/wpatrol)](https://github.com/encodia/wpatrol/releases/latest)
[![License](https://img.shields.io/github/license/encodia/wpatrol)](LICENSE)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/encodia/wpatrol/badge)](https://scorecard.dev/viewer/?uri=github.com/encodia/wpatrol)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/17246/badge)](https://www.bestpractices.dev/projects/17246)

[English](README.md) · **Italiano**

**Una pattuglia di sicurezza per tutti i siti WordPress del tuo server.** Un solo binario statico trova tutte le installazioni WordPress di un server Linux e le controlla ogni giorno dall'esterno: malware, file modificati, nuovi amministratori e tutto ciò che un attaccante potrebbe scaricare. Quando compare qualcosa di nuovo, ricevi un avviso via email, Discord, Slack o Telegram.

<p align="center">
  <img src="docs/images/scan.svg" alt="Output di wpatrol scan: un sito compromesso con un file del core modificato, PHP nascosto in uploads e un nuovo amministratore; un altro sito con una copia scaricabile di wp-config.php, un dump del database e una cartella .git nella web root" width="880">
</p>

> **Stato:** in sviluppo attivo, prima della versione 1.0. Configurazione e output possono ancora cambiare tra una versione e l'altra: le note di ogni release lo indicano.

## Perché wpatrol

- **Controlla dall'esterno del sito.** I plugin di sicurezza girano dentro WordPress, quindi un sito compromesso può disattivarli o ingannarli. wpatrol non esegue mai il codice dei siti: legge i file come testo e il database in sola lettura (vedi [Principi](#principi)).
- **Tutti i siti del server, niente da configurare sito per sito.** Installazioni classiche, Bedrock, Radicle e app di RunCloud vengono trovate da sole, e un nuovo sito viene controllato dalla scansione successiva.
- **Ti dice cosa c'è di nuovo.** Ogni problema viene notificato una volta, l'avviso dice quando è risolto, un riepilogo settimanale per server conferma che wpatrol è ancora in funzione e un [heartbeat](#heartbeat-dead-mans-switch) permette a Uptime Kuma, healthchecks.io e monitor simili di avvisarti quando si ferma.
- **Pochi falsi positivi.** Firme precise di malware noti invece di pattern generici: su 15 dei plugin più diffusi (circa 24.000 file PHP) non segnala nulla. I [livelli](#livelli), come in PHPStan, scelgono quanto vedere.
- **Fatto per integrarsi.** Output JSON, codici di uscita per gli script ed eventi per Wazuh e altri SIEM.
- **Release verificabili.** Firmate con minisign, con provenienza della build e SBOM; `self-update` rifiuta qualunque release non firmata con la chiave di wpatrol.

## Cosa trova

| | |
|---|---|
| **Compromissione** | File del core, dei plugin e dei temi diversi dalle release ufficiali di wordpress.org · malware PHP e JavaScript noti (web shell, WP-VCD, Balada Injector, skimmer di carte di credito, spam SEO) · PHP nascosto in `uploads` · amministratori nuovi o promossi · indirizzo del sito cambiato · codice iniettato nel database · eventi cron sospetti |
| **Esposizione** | Vulnerabilità note di core, plugin e temi (Wordfence Intelligence, chiave API gratuita) · copie scaricabili di `wp-config.php`, file `.env`, dump del database e backup · `.git` nella web root · configurazione leggibile dagli altri utenti del server · errori mostrati ai visitatori |
| **Igiene** | WordPress senza le correzioni di sicurezza · plugin chiusi o abbandonati · PHP non più supportato · amministratori senza autenticazione a due fattori · editor di temi e plugin attivo |
| **Manutenzione** | Salute del database: crescite anomale, opzioni in autoload pesanti, transient scaduti, code piene |

L'elenco completo, con le gravità, è in [Controlli](#controlli).

## Avvio rapido

```sh
# 1. Installa: verifica la release e pianifica una scansione giornaliera
curl -fsSL https://github.com/encodia/wpatrol/releases/latest/download/install.sh | sudo sh -s -- --timezone Europe/Rome

# 2. Aggiungi un webhook Discord o Slack, un bot Telegram o un account email a /etc/wpatrol/config.yaml, poi provalo
sudo wpatrol notify test

# 3. Prima scansione
sudo wpatrol scan
```

Da qui in poi la scansione giornaliera invia gli avvisi da sola. Opzioni, installazione senza `sudo`, aggiornamento e disinstallazione sono in [Installazione](#installazione).

**Indice:** [Principi](#principi) · [Installazione](#installazione) · [Utilizzo](#utilizzo) · [Livelli](#livelli) · [Controlli](#controlli) · [Configurazione](#configurazione) · [Notifiche](#notifiche) · [Come vengono trovate le installazioni](#come-vengono-trovate-le-installazioni) · [Sviluppo](#sviluppo) · [Contribuire](#contribuire) · [Privacy](#privacy) · [Licenza](#licenza-e-note-legali)

## Principi

- **Non esegue mai il codice dei siti.** wpatrol non carica WordPress, non usa WP-CLI e non esegue `wp-config.php`: legge i file come testo. Un sito compromesso non deve poter influenzare il controllo.
- **Nel database legge soltanto.** Per controllare gli amministratori si collega al database del sito con le credenziali della sua configurazione, in una sessione in sola lettura: esegue solo `SELECT`, e il server rifiuta comunque qualunque scrittura.
- **Dichiara cosa non ha potuto controllare.** Percorsi non leggibili, configurazioni non trovate e controlli non eseguibili vengono sempre riportati, mai saltati in silenzio.
- **Un solo binario statico.** Nessuna dipendenza da installare sul server: funziona sulle principali distribuzioni Linux, su amd64 e arm64.

## Installazione

```zsh
curl -fsSL https://github.com/encodia/wpatrol/releases/latest/download/install.sh | sudo sh -s -- --timezone Europe/Rome
```

L'installer:
1. scarica il binario per l'architettura del server (amd64 o arm64) dalle release pubbliche;
2. lo verifica con i checksum SHA-256 pubblicati, e anche con la firma minisign se sul server è installato il comando `minisign`;
3. lo installa in `/usr/local/bin/wpatrol`;
4. crea `/etc/wpatrol/config.yaml` (permessi 600) se non esiste già;
5. installa la scansione giornaliera.

Opzioni (da passare dopo `sh -s --`):

| Opzione | Significato |
|---|---|
| `--times 05:00,14:00` | Orari della scansione giornaliera (default 05:00 e 14:00) |
| `--timezone Europe/Rome` | Fuso orario degli orari; senza, vale quello del server |
| `--version v0.2.0` | Installa una versione specifica |
| `--no-schedule` | Non installa la scansione giornaliera |
| `--uninstall` | Rimuove wpatrol e la pianificazione, mantenendo configurazione e stato (vedi [Disinstallazione](#disinstallazione)) |
| `--uninstall --purge` | Rimuove anche configurazione e stato (`/etc/wpatrol` e `/var/lib/wpatrol`) |

Dopo l'installazione: inserisci i canali di notifica in `/etc/wpatrol/config.yaml`, poi esegui `wpatrol notify test` e `wpatrol scan`.

### Senza sudo

Sui server dove non puoi usare `sudo` basta lo stesso comando senza `sudo`:

```zsh
curl -fsSL https://github.com/encodia/wpatrol/releases/latest/download/install.sh | sh -s -- --timezone Europe/Rome
```

wpatrol si installa per il tuo utente e, quando non gira come root, usa da solo questi percorsi (senza bisogno di `--config`):

| | come root | come utente |
|---|---|---|
| Programma | `/usr/local/bin/wpatrol` | `~/.local/bin/wpatrol` |
| Configurazione | `/etc/wpatrol/config.yaml` | `~/.config/wpatrol/config.yaml` |
| Stato e cache | `/var/lib/wpatrol` | `~/.local/state/wpatrol` |
| Cartelle in cui cercare i siti | `/home`, `/var/www`, `/srv` | la tua home |
| Scansione giornaliera | timer systemd | il tuo crontab |

Opzioni, aggiornamenti (`wpatrol self-update`) e comandi sono gli stessi. Se `~/.local/bin` non è nel `PATH`, l'installer mostra la riga da aggiungere a `~/.zshrc`. Differenze da tenere presenti:
- **vengono controllati solo i file che il tuo utente può leggere**. Le cartelle di altri utenti, se le indichi in `discovery.roots`, risultano "not scanned (permission denied)";
- non ci sono i limiti di CPU e memoria di systemd. La scansione gira comunque con priorità minima di CPU (`nice`) e, dove c'è `ionice`, di disco;
- l'output dell'ultima scansione pianificata è in `~/.local/state/wpatrol/last-scan.txt`, sovrascritto a ogni esecuzione. `wpatrol schedule status` mostra le righe nel crontab e l'ora dell'ultima esecuzione.

### Aggiornamento

```zsh
sudo wpatrol self-update            # installa l'ultima versione, se più recente
sudo wpatrol self-update --check    # dice solo se c'è un aggiornamento (codice di uscita 1 se c'è)
sudo wpatrol self-update --rollback # torna alla versione precedente
sudo wpatrol self-update --version v0.2.0
```

Ogni aggiornamento verifica la **firma minisign** di `checksums.txt` con la chiave pubblica incorporata nel binario, poi il checksum del binario. Una release non firmata con la chiave di wpatrol viene rifiutata, anche se qualcuno riuscisse a pubblicarla al posto giusto. La sostituzione è atomica e la versione precedente resta in `/usr/local/bin/wpatrol.prev`.

#### Aggiornare da una versione precedente

Le nuove impostazioni hanno sempre un valore predefinito, quindi una configurazione esistente continua a funzionare senza modifiche. Cosa cambia, e cosa si può voler impostare:

| Da | A | Cosa fare |
|---|---|---|
| prima della 0.16.0 | 0.16.0 o successive | Eseguire una volta `sudo wpatrol schedule install`: così il servizio di scansione può scrivere in `/var/log/wpatrol`, dove vengono salvati i report (e dove sta il file di eventi suggerito). Fino ad allora le scansioni pianificate girano comunque, ma non possono salvare i report e scrivono `report: … read-only file system` nel journal. |
| prima della 0.16.0 | 0.16.0 o successive | **I report delle scansioni vengono salvati e conservati per 90 giorni** (vedi [Risultati completi delle scansioni](#risultati-completi-delle-scansioni)). Per conservarli per un periodo diverso, o per non salvarli, aggiungere `reports.max_age` alla configurazione (sotto). |

```yaml
reports:
  max_age: 365d    # predefinito 90d; anche 30d, 720h…; 0 non salva report
```

`wpatrol config check` mostra le impostazioni in uso, compresi i valori predefiniti: la riga `reports:` dice dove vengono conservati i report, per quanto tempo e se è il valore predefinito.

Gli aggiornamenti automatici sostituiscono solo il binario: quello che fa `schedule install` va eseguito a mano, una volta per server.

#### Aggiornamenti automatici

Un job giornaliero può installare da solo le nuove release. È spento per impostazione predefinita e si attiva nella configurazione.

**Come attivarli**, una volta per server (senza root, esegui gli stessi comandi senza `sudo`; la configurazione è allora `~/.config/wpatrol/config.yaml`):

1. Aggiorna a mano a una versione che preveda gli aggiornamenti automatici (v0.13.0 o successiva):
   ```sh
   sudo wpatrol self-update
   ```
2. Installa il job giornaliero di aggiornamento. Gli orari delle scansioni già installati restano quelli:
   ```sh
   sudo wpatrol schedule install
   ```
3. Aggiungi a `/etc/wpatrol/config.yaml`:
   ```yaml
   update:
     auto: patch   # off (predefinito), patch, minor o all
     delay: 2d     # solo release pubblicate da almeno questo tempo (0, 12h, 2d…)
   ```
4. Controlla:
   ```sh
   sudo wpatrol config check
   ```
   Deve comparire `auto update: patch, releases published at least 2d ago`, senza avvisi.

Rispetta quest'ordine: una versione senza aggiornamenti automatici rifiuta una configurazione con `update`, e le sue scansioni fallirebbero finché non viene aggiornata.

| `auto` | Installa da solo | Esempio |
|---|---|---|
| `off` | niente (predefinito) | |
| `patch` | le correzioni della versione installata | 0.13.0 → 0.13.1 |
| `minor` | le nuove versioni con lo stesso primo numero; prima della 1.0 possono cambiare configurazione o comportamento | 0.13 → 0.14, 1.2 → 1.3 |
| `all` | ogni nuova versione, comprese le major | 1.4 → 2.0 |

`patch` è la scelta sicura. Le versioni che `auto` non copre vengono annunciate dalle scansioni come disponibili, specificando che vanno installate a mano: leggine le note, poi `sudo wpatrol self-update`.

**Come funziona**
- **Quando.** Il job gira una volta al giorno, tra le 03:00 e le 04:59 ora del server, a un minuto diverso per ogni server (lo mostra `wpatrol schedule install`; `systemctl list-timers wpatrol-update.timer` mostra la prossima esecuzione). Una release viene installata alla prima esecuzione dopo che è stata pubblicata da almeno `delay`: con `0`, entro un giorno.
- **Cosa controlla.** La solita firma e il checksum, poi il nuovo binario viene provato su questo server: deve partire e accettare la configurazione (`config check`). Se non succede, non viene sostituito nulla e l'errore viene notificato.
- **Cosa notifica.** Ogni aggiornamento ("aggiornato da 0.13.0 a 0.13.1", con il comando per tornare indietro) e ogni errore, una volta per release, sui canali di `notify`.
- **Tornare indietro.** `sudo wpatrol self-update --rollback` ripristina la versione sostituita dall'ultimo aggiornamento.
- **Log.** `journalctl -u wpatrol-update` con systemd. `sudo wpatrol self-update --auto` esegue subito il job e dice cosa farebbe o ha fatto.
- **Perché un job a parte.** La scansione non può scrivere il binario (filesystem in sola lettura), quindi una scansione influenzata da un sito compromesso non può sostituirlo; il job di aggiornamento può scrivere solo la cartella del binario. Una release le cui scansioni falliscono può comunque essere sostituita dalla successiva.
- `delay` dà il tempo di accorgersi di una release difettosa, o di una chiave di firma rubata, prima che arrivi su tutti i server. Finché `auto` è `off` non succede nulla, quindi il job viene sempre installato: attivare o disattivare gli aggiornamenti è solo una modifica della configurazione.
- Senza root il job è una riga del tuo crontab e aggiorna `~/.local/bin/wpatrol`.

**Verificare una release da sé.** Oltre alla firma minisign, ogni file di una release ha un'**attestazione di provenienza**, che dimostra che è stato compilato dal workflow di release di questo repository a partire dal commit del tag, e ogni binario ha uno **SBOM** CycloneDX (`wpatrol_linux_amd64.cdx.json`) con i moduli compilati al suo interno. L'attestazione è pubblicata anche come file della release (`wpatrol.intoto.jsonl`):

```zsh
gh attestation verify wpatrol_linux_amd64 --repo encodia/wpatrol
minisign -Vm checksums.txt -P RWSXejvH8y0MDLwMms3qgy74abIGkhYX48eFJ3vnpaR8aBQYEDeqMHuL
sha256sum -c --ignore-missing checksums.txt
```

### Scansione giornaliera

```zsh
sudo wpatrol schedule install --times 05:00,14:00 --timezone Europe/Rome
sudo wpatrol schedule status    # prossime esecuzioni ed esito dell'ultima
sudo wpatrol schedule remove
journalctl -u wpatrol           # log delle scansioni (systemd)
sudo wpatrol report             # risultati completi dell'ultima scansione
journalctl -u wpatrol-feed      # log degli aggiornamenti del feed
journalctl -u wpatrol-update    # log degli aggiornamenti automatici
```

Con systemd vengono installati `wpatrol.service` e `wpatrol.timer`, più `wpatrol-feed.service` e `wpatrol-feed.timer` per l'aggiornamento orario del feed delle vulnerabilità (vedi [Vulnerabilità note](#vulnerabilità-note)) e `wpatrol-update.service` e `wpatrol-update.timer` per gli aggiornamenti automatici, che non fanno nulla se `update.auto` non è impostato (vedi [Aggiornamenti automatici](#aggiornamenti-automatici)). Rilanciando `wpatrol schedule install` senza `--times` e `--timezone` gli orari già installati restano quelli. Il servizio della scansione esegue `wpatrol scan --notify` facendo il possibile per non disturbare i siti:
- priorità minima di CPU e disco (`Nice=19`, I/O in classe idle), al massimo mezzo core (`CPUQuota=50%`); oltre 384 MB di memoria il kernel recupera la cache dei file letti, e 1 GB è il limite rigido;
- filesystem in sola lettura tranne `/var/lib/wpatrol` (stato) e `/var/log/wpatrol` (eventi, report), più le cartelle indicate altrove nella configurazione per questi; nessun privilegio oltre alla lettura dei file;
- se il server era spento all'orario previsto, la scansione parte all'avvio successivo.

Il codice di uscita 1 (problemi trovati) non è un errore. Il 2 (controlli non eseguiti, notifiche non inviate) marca il servizio come fallito ed è visibile con `systemctl --failed`.

Se `journalctl -u wpatrol` mostra "killed by the OOM killer", la scansione ha raggiunto il limite di memoria del servizio. A riempirlo è soprattutto la cache dei file letti che il kernel tiene (`anon-rss` nel messaggio del kernel, cioè la memoria di wpatrol, resta piccola), sui server con moltissimi file e soprattutto dopo un riavvio. Il servizio ora ha `MemoryHigh=384M` e `MemoryMax=1G`; una pianificazione installata prima, con il solo `MemoryMax=512M`, li ottiene con `sudo wpatrol schedule install`. Oppure il limite si può alzare solo su quel server, con un override che installazioni e aggiornamenti mantengono:

```zsh
sudo mkdir -p /etc/systemd/system/wpatrol.service.d
printf '[Service]\nMemoryMax=1536M\n' | sudo tee /etc/systemd/system/wpatrol.service.d/memory.conf
sudo systemctl daemon-reload
```

Senza systemd viene scritto `/etc/cron.d/wpatrol`, con l'output inviato a syslog. Da utente, senza root, le righe vengono aggiunte al tuo crontab tra due commenti `# BEGIN wpatrol` / `# END wpatrol`. Le altre righe del crontab non vengono toccate.

**Fuso orario con cron.** cron non gestisce i fusi orari. Se `--timezone` è diverso da quello del server, wpatrol scrive due righe per ogni orario, una per l'ora solare e una per l'ora legale. Per esempio, con il server in UTC, le 05:00 di Roma diventano le 03:00 e le 04:00. La scansione partita all'ora sbagliata esce subito senza fare nulla, quindi la scansione parte sempre all'ora giusta, anche dopo il cambio dell'ora.

**Quanto pesa una scansione.** Misure fatte su 6 siti completi, uno con 28.800 file in `uploads`, con la cache del disco già calda:
- prima scansione: 2 secondi, 750 MB letti;
- scansioni successive: 0,7 secondi, 7 MB letti, 40 MB di memoria.

La prima scansione legge per intero i file del core (circa 3.300 file, 100 MB per sito) e i primi 1024 byte di ogni file in `uploads`; le scansioni successive leggono solo i file nuovi o modificati. Il *change time* di un file viene aggiornato dal kernel a ogni modifica e non si può falsificare con `touch`, quindi un file modificato viene sempre riletto:
- l'MD5 di ogni file del core viene salvato in `core-cache/` (un file per sito) e confrontato con dimensione, data di modifica, *change time* e inode del file;
- per `uploads`, che può contenere milioni di file, vengono salvati in `uploads-state/` solo l'inizio dell'ultimo controllo completo e i file trovati sospetti (poche centinaia di byte per sito): un file con *change time* precedente non è cambiato da allora. La memoria non cresce con il numero di file. I file PHP e gli `.htaccess` in `uploads` vengono letti sempre. Leggere meno significa anche meno cache dei file del kernel addebitata al servizio, che è ciò che ne riempie il limite di memoria. Su un server reale, con la cache fredda, conta soprattutto l'I/O del disco; la priorità idle lascia comunque la precedenza ai siti.

`--timings` mostra dove va il tempo: quanto ha impiegato ogni controllo, i siti più lenti per ciascuno e i siti più lenti in assoluto.

```zsh
sudo wpatrol scan --timings
```

### Disinstallazione

Per togliere wpatrol da un server, con configurazione, stato e scansioni pianificate:

```zsh
curl -fsSL https://github.com/encodia/wpatrol/releases/latest/download/install.sh | sudo sh -s -- --uninstall --purge
```

Sui server senza `sudo` è lo stesso comando, senza `sudo`. Funziona anche se il programma è già stato cancellato a mano.

Cosa viene rimosso:

| | come root | come utente |
|---|---|---|
| Scansione pianificata | timer e servizi systemd della scansione e del feed (fermati e disabilitati), gli override creati con `systemctl edit` (`wpatrol.service.d/`), oppure `/etc/cron.d/wpatrol`. Lo stato "failed" dell'ultima esecuzione viene azzerato, così un monitoraggio come Prometheus/Grafana smette di segnalarlo | il blocco `# BEGIN wpatrol` … `# END wpatrol` del crontab; le altre righe restano |
| Programma | `/usr/local/bin/wpatrol` e la versione precedente `wpatrol.prev` | `~/.local/bin/wpatrol` e `wpatrol.prev` |
| Configurazione (solo con `--purge`) | `/etc/wpatrol` | `~/.config/wpatrol` |
| Stato (solo con `--purge`) | `/var/lib/wpatrol`: problemi già notificati, cache, amministratori approvati (`admins.json`, con login ed email) | `~/.local/state/wpatrol` |
| Eventi (solo con `--purge`) | `/var/log/wpatrol` (un file eventi messo altrove va cancellato a mano) | nella cartella dello stato |

Senza `--purge` configurazione e stato restano sul server. Serve per reinstallare wpatrol più avanti senza rifare la configurazione e senza ricevere di nuovo le notifiche già inviate.

**Fuori dal server**, se il server non deve più inviare notifiche:
- su Discord cancella il webhook usato solo da quel server (Impostazioni del canale → Integrazioni → Webhook); su Slack rimuovi il suo webhook dall'app Slack (Incoming Webhooks); su Telegram togli il bot dalla chat, oppure revoca il suo token con @BotFather (`/revoke`) se serviva solo a quel server;
- per Amazon SES con chiavi di accesso, disattiva o cancella le chiavi dell'utente IAM dedicato a quel server;
- se il server non c'è più, aspettati che non arrivi più il suo riepilogo settimanale: è normale.

**A mano**, senza l'installer:

```zsh
sudo wpatrol schedule remove                 # timer/servizio systemd o voce cron
sudo rm -rf /etc/systemd/system/wpatrol.service.d && sudo systemctl daemon-reload
sudo rm -f /usr/local/bin/wpatrol /usr/local/bin/wpatrol.prev
sudo rm -rf /etc/wpatrol /var/lib/wpatrol /var/log/wpatrol   # configurazione, stato, eventi
```

## Utilizzo

```zsh
# Elenca le installazioni WordPress trovate (default: /home, /var/www, /srv)
sudo wpatrol sites

# Cerca solo in alcune cartelle, escludendone altre
sudo wpatrol sites --root /home --exclude /home/backup

# Output JSON
sudo wpatrol sites --json

# Scansione di tutte le installazioni trovate
sudo wpatrol scan
sudo wpatrol scan --json

# Scansione con invio dei problemi nuovi ai canali configurati
sudo wpatrol scan --notify

# Approvare le modifiche legittime segnalate (amministratori, indirizzi del
# sito, eventi cron nuovi dei mu-plugin, file di plugin e temi premium o
# custom): mostra tutto e chiede conferma
sudo wpatrol approve shop-example-com
sudo wpatrol approve --all

# Risultati completi dell'ultima scansione, o di una precedente, senza rifarla
sudo wpatrol report
sudo wpatrol report --list

# Amministratori di ogni sito
sudo wpatrol admins list

wpatrol version
```

Va eseguito come root per poter leggere i file di tutti gli utenti.

### Colori ed emoji

Nel terminale l'output è colorato e usa le emoji per la gravità: 🔴 critical, 🟠 high, 🟡 medium, 🔵 low, ⚪ info, ⚠️ per i controlli non eseguiti e ✅ quando non c'è nulla da segnalare.

Quando l'output non va a un terminale (log di systemd, cron, pipe, file) wpatrol scrive testo semplice, senza colori né emoji. Si può forzare con `--color always` o `--color never`; la variabile d'ambiente `NO_COLOR` disattiva i colori.

### Codici di uscita

| Codice | Significato |
|---|---|
| 0 | Scansione completata, niente da segnalare |
| 1 | Scansione completata, problemi segnalati al livello scelto (e alla gravità, con `--severity`) |
| 2 | Nessun problema trovato ma alcuni controlli non sono stati eseguiti, invio delle notifiche fallito, oppure errore di wpatrol |

### Livelli

Come in PHPStan, un **livello** decide cosa la scansione mostra e notifica. Ogni livello aggiunge qualcosa al precedente. Il default è **3**:

| Livello | Si aggiunge | Esempi |
|---|---|---|
| 1 | segni di compromissione high e critical | malware, file del core o dei plugin modificati, PHP in `uploads`, nuovo amministratore, `siteurl` cambiato, codice iniettato |
| 2 | compromissione medium; esposizione high e critical | iframe nascosti e redirect nel database, hook cron nuovi nei mu-plugin; vulnerabilità gravi, dump e `.env` scaricabili, chiavi di esempio, `wp-config.php` leggibile da altri utenti, WordPress senza le correzioni di sicurezza |
| 3 | esposizione medium | vulnerabilità medie, archivi nella web root, `.git` nella web root, debug visibile, `debug.log` nella web root |
| 4 | igiene medium; compromissione ed esposizione low | PHP fuori supporto, plugin chiusi su wordpress.org (non per sicurezza), crescita insolita del database, backup protetti solo da `.htaccess` |
| 5 o `max` | tutto | amministratori senza 2FA, `DISALLOW_FILE_EDIT`, plugin abbandonati, XML-RPC, salute del database, aggiornamenti disponibili |

```yaml
level: 3
```

```zsh
wpatrol scan --level 1      # solo i segni di un attacco
wpatrol scan --level max    # tutto
```

**Solo alcune gravità a video.** `--severity` mostra solo le segnalazioni di una gravità o superiore, tra quelle del livello: `--severity critical` solo le critical, `--severity high` high e critical. Filtra l'output (testo e JSON) e il codice di uscita, non le notifiche e gli eventi; i controlli che non hanno potuto girare vengono sempre mostrati.

```zsh
sudo wpatrol scan --severity critical
```

- **Categorie.** Ogni segnalazione ha una categoria, che insieme alla gravità decide il livello:
  - **compromissione**: il sito è stato attaccato? (`core-integrity`, `uploads-php`, `content-malware`, `plugin-integrity`, `admin-users`, `database`);
  - **esposizione**: chi attacca può usarla adesso? (`vulnerabilities`, `sensitive-files`, `permissions`, `hardening`, `http`, e da `outdated` WordPress senza le correzioni di sicurezza e i plugin chiusi per sicurezza);
  - **igiene**: rende un attacco più facile? (`outdated`, 2FA, `DISALLOW_FILE_EDIT`, siti con lo stesso utente di sistema, XML-RPC, elenco degli utenti, crescita insolita del database);
  - **manutenzione**: la salute del sito (`db-health`, plugin attivi mancanti su disco).

  La categoria compare nel JSON e negli eventi.
- **Livello indicato.** La scansione lo indica nella prima riga ("Checked 12 site(s) at level 3"). Le notifiche lo indicano in fondo: nel piè di pagina dei messaggi Discord, Slack e Telegram, nella firma dell'email.
- **Fuori livello.** La scansione dice quante segnalazioni sono sotto il livello e non vengono mostrate; il riepilogo periodico ne riporta il numero. Il codice di uscita, le notifiche e il riepilogo periodico considerano solo quelle mostrate.
- **Eventi.** Gli eventi per il SIEM contengono sempre tutto, indipendentemente dal livello: il filtro si fa lì.
- **Controlli non riusciti.** I "non eseguito" si vedono a ogni livello: sono buchi nella copertura, non problemi del sito.
- **Abbassare il livello.** Le segnalazioni già notificate che finiscono sotto il nuovo livello risultano risolte, una volta.

## Controlli

| Controllo | Cosa segnala | Gravità |
|---|---|---|
| `core-integrity` | File di WordPress modificati rispetto ai checksum ufficiali di wordpress.org (per versione e lingua) | critical per i PHP, high per i JavaScript, medium per gli altri |
| | File PHP estranei in `wp-admin` e `wp-includes` | high |
| | File PHP estranei nella cartella del core | high se il core è in una sottocartella (Bedrock, Radicle), medium nel layout classico |
| | File PHP nella web root di Bedrock e Radicle (`web/`, `public/`) diversi da `index.php` e `wp-config.php` | high |
| | File con nomi usati da malware noti in `wp-admin`/`wp-includes` (`wp-vcd.php`, `wp-tmp.php`, `wp-feed.php`, `class.wp.php` di WP-VCD) | critical |
| | File mancanti in `wp-admin` e `wp-includes` (con l'indicazione se ne esiste una copia dal nome troncato; i `.txt` come `license.txt` sono ignorati) | medium |
| | Copie con il nome troncato di file del core, lasciate da un'estrazione incompleta dell'archivio | low |
| | Copie di backup di file del core (`load.php.orig`, `.bak`, `.old`…) | low |
| `uploads-php` | Codice PHP nascosto in file con altre estensioni (il classico finto `.ico`) | critical |
| | File PHP nella cartella `uploads` | high |
| | `.user.ini` o `php.ini` in `uploads`; `.htaccess` che abilita l'esecuzione di PHP (`AddType application/x-httpd-php` e simili; il blocco di Wordfence con `AddHandler cgi-script`, che invece la disabilita, non viene segnalato) o che contiene una delle direttive pericolose elencate sotto `content-malware` | high |
| | Nomi che nascondono un'estensione PHP (`foto.php.jpg`) | medium |
| `core-integrity` | `.user.ini` o `php.ini` in `wp-admin`/`wp-includes` | high |
| | `.htaccess` in `wp-admin`/`wp-includes` (spesso è una protezione aggiunta di proposito) | info |
| `content-malware` | Firme di malware noti in temi, plugin, mu-plugins e negli altri file PHP di `wp-content` (esclusa `uploads`, che ha il suo controllo): WP-VCD, codice decodificato ed eseguito con `eval`, comandi presi dalla richiesta ed eseguiti, web shell (WSO, b374k, c99…), nomi di funzione nascosti con escape esadecimali, `include` di percorsi offuscati, `.htaccess` a lista bianca (anche nella web root) | critical |
| | JavaScript iniettato nei file `.js` e `.php` di temi e plugin: NDSW/NDSJ, indirizzi nascosti come codici di carattere (Balada Injector), `<script` in base64, `eval(atob(…))`, skimmer di carte di credito | critical |
| | Codice offuscato aggiunto in fondo a uno script, script caricati da un indirizzo IP, spam SEO (link nascosti verso farmacie e casinò, spam di scommesse "slot gacor", contenuti mostrati solo a Googlebot) | high (critical il cloaking per Googlebot) |
| | `.htaccess` della web root e di `wp-content` con direttive pericolose: `auto_prepend_file` o `auto_append_file` (tranne `none` e i loader dei plugin firewall noti), redirect verso un altro sito solo per i visitatori o i crawler dei motori di ricerca, PHP eseguito in file con altre estensioni (`.jpg`, `.ico`, `.txt`…) | high |
| | Corrispondenze con le regole YARA configurate in `malware_rules` (vedi [Regole YARA esterne](#regole-yara-esterne)) | la gravità o lo score della regola, oppure high |
| `plugin-integrity` | File di plugin e temi pubblicati su wordpress.org diversi dalla release ufficiale della versione installata | critical per i PHP, high per i JavaScript |
| | File PHP aggiunti a plugin e temi di wordpress.org | high |
| | Plugin e temi premium o sviluppati da voi, e mu-plugins: file PHP cambiati o aggiunti senza una nuova versione o un nuovo deploy | high (medium per i JavaScript) |
| `outdated` | WordPress con correzioni di sicurezza non installate | high |
| | Plugin chiusi su wordpress.org per un problema di sicurezza (per altri motivi: medium) | high |
| | Versione di PHP del sito senza più correzioni di sicurezza (meno di 90 giorni alla fine: low) | medium |
| | Plugin e temi non aggiornati dal loro autore da oltre due anni; WordPress all'ultima release di un ramo vecchio | low |
| | Aggiornamenti disponibili di plugin e temi | info |
| `sensitive-files` | Copie di `wp-config.php` servite come testo (`wp-config.php.bak`, `.old`, `.txt`, file `.swp` dell'editor…) e `.env` con password o chiavi nella web root | critical (high per le copie di `wp-config` senza credenziali, medium per i `.env` senza segreti) |
| | Dump del database (`.sql`, `.sql.gz`, `.mysql`…) nella web root | high |
| | Archivi (`.zip`, `.tar.gz`, `.7z`, `.wpress`…) nella web root, spesso backup dell'intero sito | medium |
| | Backup dei plugin (UpdraftPlus, All-in-One WP Migration, Duplicator, BackWPup, WPvivid…) nelle loro cartelle dentro la web root, un finding per cartella | low |
| | Dump e archivi nel progetto Bedrock/Radicle fuori dalla web root (non raggiungibili dal web) | low |
| `database` | Indirizzo del sito (`home`) o di WordPress (`siteurl`) cambiato rispetto al riferimento approvato | high |
| | Codice iniettato in opzioni, contenuti, dati dei page builder ed eventi cron: PHP malevolo, JavaScript offuscato, script da indirizzi IP | critical (PHP), high |
| | Evento cron gestito da codice in `uploads` o tra i file di `wp-content` (fuori da plugin, temi e drop-in) | high |
| | Nuovo evento cron gestito da un mu-plugin o da un drop-in (da approvare) | medium |
| | Iframe nascosti, redirect che dipendono dal visitatore | medium |
| | Plugin attivo che punta fuori dalla cartella dei plugin | high |
| | Plugin attivo che non esiste più su disco | low |
| `db-health` | Crescita insolita di utenti, articoli e pagine pubblicati, opzioni rispetto alla storia del sito | medium |
| | Opzioni in autoload oltre 800 KB, transient scaduti accumulati, code di Action Scheduler piene, revisioni in eccesso, metadati orfani | low |
| | Tabella cresciuta in modo insolito | info |
| `vulnerabilities` | Versioni di core, plugin e temi con vulnerabilità note (feed di Wordfence Intelligence, serve una chiave API gratuita) | dal punteggio CVSS: critical ≥ 9, high ≥ 7, medium ≥ 4; un livello in meno per plugin e temi disattivati |
| `permissions` | `wp-config.php` o `.env` leggibili da tutti gli utenti del server (e raggiungibili: le cartelle sopra sono attraversabili) | high con siti di più utenti, medium altrimenti |
| | Configurazione leggibile da un gruppo condiviso con i siti di altri utenti | high |
| | Cartelle e file PHP scrivibili da tutti (777, 666) | high (medium per gli altri file) |
| | Più siti con lo stesso utente di sistema | low |
| `hardening` | Chiavi segrete (salt) lasciate al valore di esempio; `allow_url_include` o `auto_prepend_file` sconosciuto in `.user.ini`/`php.ini` | high |
| | Errori mostrati ai visitatori (`WP_DEBUG` senza `WP_DEBUG_DISPLAY` a false), `debug.log` nella web root, `.git`/`.svn`/`.hg` nella web root, chiavi segrete uguali a quelle di un altro sito, `display_errors` attivo | medium |
| | `DISALLOW_FILE_EDIT` non impostato (editor di temi e plugin nella bacheca) | low |
| `http` (opzionale) | File segnalati da `sensitive-files` e `hardening` scaricabili davvero: la gravità sale di un livello (almeno high); se il server web li nega scende a low | high, critical |
| | Richieste di file `.php` in `uploads` passate a PHP, elenco delle cartelle attivo in `uploads` | medium |
| | XML-RPC attivo, nomi utente elencabili (REST API, `?author=1`), solo con `http.probes` | low |
| `admin-users` | Nuovo amministratore (creato o promosso), email o login di un amministratore cambiati, ruolo che ottiene permessi da amministratore. Restano segnalati finché non vengono approvati | high |
| | Amministratore rimosso o declassato | medium |
| | Nuova application password di un amministratore | high |
| | Amministratori senza autenticazione a due fattori (Two Factor, Solid Security, WP 2FA, Wordfence Login Security) | low |
| | Prima verifica di un sito: elenco degli amministratori registrati come riferimento, da controllare una volta | medium (una sola volta) |

### Temi e plugin

Il controllo `content-malware` cerca in temi e plugin **firme precise** di malware noti, non costrutti generici: `base64_decode` da solo, per esempio, è usato da moltissimi plugin legittimi e non viene segnalato. Su 15 dei plugin più diffusi (WooCommerce, Elementor, Yoast, Jetpack…, 540 MB, circa 24.000 file PHP) non dà alcun falso positivo.

Oltre ai file PHP vengono controllati i file **`.js`** di temi e plugin, perché molte infezioni recenti iniettano JavaScript: redirect verso truffe, finti aggiornamenti del browser, skimmer che rubano le carte di credito dalle pagine di checkout di WooCommerce. Anche nei file PHP, che generano l'HTML, si cercano script iniettati e spam SEO:

- **NDSW/NDSJ**: il loader che si accoda a tutti i `.js` di un sito (`if(typeof ndsw===undefined)…HttpClient`);
- **indirizzi nascosti come codici di carattere**: `String.fromCharCode(104,116,116,112…)` e `chr(104).chr(116)…` compongono "http", tipico di Balada Injector;
- **`<script` codificato in base64** e decodificato dove viene stampato; **`eval` di codice decodificato** (`atob`, `unescape`, `fromCharCode`);
- **skimmer**: codice offuscato con javascript-obfuscator (nomi `_0x…` a decine) che nomina i campi della carta (`cardnumber`, `cvv`…) e invia dati con un'immagine o un beacon. I plugin di pagamento leggono gli stessi campi, ma in codice in chiaro;
- **codice offuscato aggiunto in fondo** a uno script altrimenti in chiaro (high): le iniezioni si accodano ai file, mentre gli script che l'autore offusca lo sono dall'inizio;
- **script caricati da un indirizzo IP** (high);
- **spam SEO** (high): link nascosti (`display:none`, `left:-9999px`, `font-size:0`) verso farmacie, casinò e prestiti; lo spam di scommesse indonesiano ("slot gacor", "judi online", "togel"), le cui parole i siti legittimi non stampano mai; pagine che controllano se il visitatore è Googlebot e solo a lui mostrano contenuti scaricati da un altro sito (cloaking, critical).

Le firme nuove sono state provate sui 50 plugin più installati di wordpress.org, sui plugin di pagamento di WooCommerce (Stripe, WooPayments, PayPal), sui principali antispam e su 10 temi (Astra, Kadence, GeneratePress, OceanWP, Blocksy, Neve, Hello Elementor, i temi Twenty…). In tutto sono quasi 39.000 file `.php` e `.js` e non danno alcun falso positivo. Le firme JavaScript non vengono cercate nel database, dove le iniezioni hanno già controlli propri.

Per ripetere la prova su una cartella di plugin e temi scompattati: `WPATROL_CORPUS=/percorso go test ./internal/checks -run Corpus -v`. Ogni file che corrisponde a una firma fa fallire il test.

- **Bedrock e Radicle**: oltre a `wp-content` (`web/app`, `public/content`) vengono controllate le cartelle del progetto con codice PHP fuori dalla web root: `app/`, `config/`, `resources/`, `routes/`, `bootstrap/` e `vendor/`. Per Radicle è essenziale, perché il codice del tema sta in `app/` e `resources/` e non nella cartella del tema. `storage/` (cache e viste compilate) resta esclusa. Su un progetto Bedrock reale con Acorn (i componenti di Laravel in `vendor/`, 15.000 file PHP) non dà falsi positivi.
- Le cartelle dei plugin di sicurezza (Wordfence, Sucuri, NinjaFirewall…) non vengono controllate, perché contengono a loro volta firme di malware. Lo stesso vale per cache, log e cartelle di backup. I loro `.htaccess` vengono letti comunque.
- I file fino a 2 MB vengono letti per intero; quelli più grandi solo all'inizio e alla fine, dove di solito viene iniettato il codice.
- **Cache dei risultati**: il risultato di ogni file viene salvato in `/var/lib/wpatrol/content-cache/` (un file per sito, caricato in memoria solo durante la scansione di quel sito, così la memoria usata dipende dal sito più grande e non dal numero di siti) e il file viene riletto solo se cambiano dimensione, data di modifica, *change time* o inode. Il *change time* non si può falsificare con `touch`, quindi un file modificato viene sempre riletto. Gli `.htaccess` non passano dalla cache: vengono letti a ogni scansione. Con i 15 plugin sopra, la prima scansione richiede circa 3 s e le successive circa 0,7 s.

### Regole YARA esterne

Le firme di wpatrol sono scritte e provate a mano: precise, ma poche. Le raccolte di regole mantenute da altri coprono molte più famiglie di malware, quasi sempre in formato YARA, e `content-malware` può aggiungerle alle proprie firme:

```yaml
malware_rules:
  paths: [/etc/wpatrol/rules]        # file .yar/.yara, o cartelle che li contengono
  disable: [SUSP_*, ObfuscatedPhp]   # nomi o pattern di regole da non segnalare mai
```

- **wpatrol non include regole e non ne scarica.** Le raccolte le scegli tu, ne verifichi la licenza (alcune vietano l'uso commerciale, altre sono GPL) e le tieni aggiornate, per esempio con un cron che scarica le nuove release. La cache dei risultati si rinnova da sola ogni volta che i file delle regole cambiano.
- **Il motore è di wpatrol, in Go**: il binario resta statico, senza libyara e senza `yara` sul server. Implementa la parte di YARA usata dalle regole per PHP e JavaScript: stringhe di testo (`nocase`, `wide`, `ascii`, `fullword`, `private`), stringhe esadecimali con wildcard, salti e alternative, espressioni regolari, `and`/`or`/`not`, conteggi (`#a`), posizioni (`@a[i]`, `!a[i]`, `at`, `in`), `any`/`all`/`none`/`N of`, `filesize`, `uint16(…)` e simili, aritmetica, riferimenti ad altre regole, regole `global` e `private`, `include`, e `hash.md5`/`sha1`/`sha256` (usati dagli elenchi di file legittimi).
- **Le regole che chiedono altro vengono saltate, non ignorate in silenzio**: moduli come `pe` e `math`, cicli `for`, i modificatori `xor` e `base64`, espressioni regolari con backreference o lookaround (RE2, il motore di Go, non li ha), `\b` nelle espressioni `wide`. Vengono saltate anche le regole con errori. Sono funzioni che servono soprattutto alle regole per eseguibili e documenti Windows. La scansione dice quante regole sono state saltate; `wpatrol config check` le elenca con il motivo.
- Le regole vengono cercate nei file `.php` e `.js` che `content-malware` legge, dopo le firme integrate. La gravità è quella che la regola dichiara nella sezione meta (`severity = "critical"`), oppure deriva dal suo `score`, come nelle regole di YARA Forge e signature-base: critical da 80, high da 60, medium sotto. È **high** per le regole che non hanno né l'una né l'altro. Se più regole corrispondono a un file, viene segnalata la più grave. Il messaggio riporta la regola, il suo file e la sua `description`.
- Un percorso o un file che non si riesce a leggere, un file malformato o vuoto, o una raccolta senza regole da cercare, non blocca le scansioni: le firme integrate e le regole degli altri file vengono cercate lo stesso, e `content-malware` risulta non controllato per intero su ogni sito, con il motivo.
- I file più grandi di 2 MB vengono letti solo all'inizio e alla fine (vedi sopra): `filesize` e le posizioni sono quelle del file reale, ma una condizione sulla parte non letta, come l'hash dell'intero file, risulta falsa.
- **wpatrol si fida il meno possibile dei file delle regole**, perché li scrivono altri:
  - Le cartelle e gli `include` portano solo a file `.yar` e `.yara` dentro `paths`, anche passando per link simbolici.
  - Quando wpatrol gira come root, tutto ciò che porta a un file di regole (le cartelle a partire da `/`, i link, il file) deve appartenere a root e non essere scrivibile da altri; altrimenti il file viene rifiutato. Le regole quindi non possono stare nella home di un utente, e un job che le aggiorna deve girare come root.
  - Le regole molto più grandi di qualunque regola reale vengono saltate, oppure viene saltato tutto il file, se non si può leggere oltre. La lettura delle regole può durare al massimo un minuto. Su un file che richiede alle regole più di 10 secondi vengono usate solo le firme integrate. Le regole hanno 15 minuti per ogni sito e un'ora per tutta la scansione: su un server con moltissimi file le prime scansioni possono non bastare. I file rimasti fuori vengono segnalati nell'errore di `content-malware`, e la scansione successiva riprende da lì.

**Falsi positivi.** Le regole generiche (codice "sospetto", offuscamento) segnalano molti plugin legittimi. Prima di usare una raccolta, provala su una cartella di plugin e temi diffusi: ogni corrispondenza fa fallire il test.

```sh
WPATROL_CORPUS=/percorso/plugin WPATROL_RULES=/etc/wpatrol/rules go test ./internal/checks -run Corpus -v
```

Su WordPress 7.2 con 11 plugin diffusi (WooCommerce, Elementor, Yoast SEO, Jetpack, Contact Form 7, Akismet, WPForms, UpdraftPlus, All in One SEO, LiteSpeed Cache, Classic Editor: 21.856 file `.php` e `.js`), a gennaio 2027. Tempo e picco di memoria sono quelli della prima scansione completa, su 2 core di un Apple M4:

| Raccolta | Regole caricate | Saltate | File segnalati | Prima scansione | Memoria |
|---|---|---|---|---|---|
| nessuna | | | 0 | 3 s | 34 MB |
| [YARA Forge](https://github.com/YARAHQ/yara-forge) core | 4.797 | 290 | 0 | 17 s | 114 MB |
| [signature-base](https://github.com/Neo23x0/signature-base) `thor-webshells.yar` | 624 | 0 | 0 | 4 s | 41 MB |
| signature-base `gen_webshells.yar` | 40 | 19 | 0 | 5 s | 39 MB |
| [php-malware-finder](https://github.com/jvoisin/php-malware-finder) `php.yar` | 10 | 0 | 279 | 38 s | 41 MB |

Le regole di php-malware-finder sono generiche per scelta (`NonPrintableChars` da sola segnala 128 file, `ObfuscatedPhp` 105): con wpatrol diventano falsi positivi a ogni scansione.

Le scansioni successive leggono solo i file cambiati, come per le firme integrate. Ma **ogni modifica ai file delle regole scarta i risultati di tutti i siti**, e la scansione successiva ne rilegge tutti i file: su un server con molti siti, dove la scansione pianificata è limitata a mezza CPU, conviene aggiornare le regole ogni settimana e non ogni giorno.

### Integrità di plugin e temi

Il malware viene spesso aggiunto dentro file legittimi di plugin e temi, dove le firme non sempre lo trovano. Il controllo `plugin-integrity` confronta i file con un riferimento affidabile, come `core-integrity` fa per il core.

**Plugin e temi pubblicati su wordpress.org.** Ogni file viene confrontato con la release ufficiale della versione installata: i checksum pubblicati da wordpress.org per i plugin, lo zip della versione per i temi.
- PHP modificato: critical. JavaScript modificato: high (è dove finiscono gli skimmer di carte di credito). PHP aggiunto: high.
- I file che i plugin scrivono nella loro cartella (cache, JSON, immagini) non vengono considerati.
- Le copie incluse nel pacchetto di WordPress (Hello Dolly, Akismet, i temi predefiniti) possono differire dalla release del plugin: vengono riconosciute con i checksum del core.
- I checksum ufficiali vengono messi in cache per versione, quindi le scansioni successive non li riscaricano.
- Un plugin custom che usa lo stesso nome di uno pubblicato su wordpress.org viene riconosciuto (mancano la maggior parte dei file ufficiali) e trattato come custom.

**Plugin e temi premium, custom e mu-plugins.** Senza una release pubblica, alla prima scansione wpatrol registra un **riferimento** dei loro file PHP e JavaScript. Da lì in poi segnala i file cambiati o aggiunti **senza una nuova versione e senza un nuovo deploy**: un aggiornamento (cambia la versione) e un deploy con Deployer o Capistrano (cambia la release) rinnovano il riferimento da soli. Per le modifiche legittime fatte in altro modo (per esempio un plugin custom aggiornato con `git pull` senza cambiare versione):

```zsh
sudo wpatrol approve <sito>     # mostra tutto ciò che è in attesa e chiede conferma
sudo wpatrol approve --all --yes
```

(`wpatrol integrity approve` fa lo stesso solo per plugin e temi.)

Su 15 dei plugin più diffusi e un tema predefinito, installati dagli zip ufficiali, il controllo non dà falsi positivi. La prima scansione richiede circa 2 secondi, le successive circa 1 secondo grazie alla cache degli hash.

### Permessi e isolamento tra siti

Su un server con molti siti il primo sito compromesso arriva agli altri se i permessi lo consentono. Il controllo `permissions` legge solo i metadati dei file e giudica l'accesso come fa il kernel. Un `wp-config.php` con permessi 644 conta solo se **tutte le cartelle sopra** possono essere attraversate dagli altri utenti: con la home dell'utente a 750, per esempio, il file non è raggiungibile e non viene segnalato.

- **Configurazione leggibile da tutti** (`wp-config.php`, `.env`): contiene la password del database. È high quando sul server ci sono siti di più utenti, perché un sito compromesso legge le password degli altri, e medium altrimenti. Soluzione: `chmod 640`, o 600 se PHP gira con lo stesso utente del file (come su RunCloud).
- **Gruppo condiviso:** configurazione leggibile da un gruppo (per esempio `www-data`) usato anche dalle configurazioni di siti di altri utenti: high.
- **Scrivibili da tutti:** cartelle 777 e file PHP 666 dentro il sito (compresa `uploads`, anche se collegata a `shared/`): high. Chiunque sul server può aggiungere o cambiare codice.
- **Siti con lo stesso utente di sistema:** low, solo per informazione. Tra loro non c'è isolamento, quindi è una scelta da fare consapevolmente, per esempio separando siti di clienti diversi.

### Configurazione di WordPress

Il controllo `hardening` legge la configurazione come testo, con la stessa logica usata per le credenziali del database. Per Bedrock e Radicle legge `config/application.php` e poi il file dell'ambiente indicato da `WP_ENV` (`production` se manca), le cui impostazioni prevalgono, come fa Bedrock. Segnala:

- **chiavi segrete** (`AUTH_KEY`, `NONCE_SALT`…) lasciate al valore di esempio (`put your unique phrase here`, `generateme` del `.env` di Bedrock): chiunque può falsificare i cookie di login. È high. Chiavi **uguali a quelle di un altro sito** del server, tipiche di una configurazione copiata: medium;
- **errori mostrati ai visitatori:** `WP_DEBUG` attivo senza `WP_DEBUG_DISPLAY` a false, perché WordPress li mostra per default. Rivelano percorsi e dettagli del sito: medium;
- **`debug.log` nella web root:** si scarica dal browser e contiene percorsi, query e a volte dati personali: medium;
- **`.git`, `.svn`, `.hg` nella web root:** codice e storia scaricabili se il server web non li blocca: medium;
- **`.user.ini`/`php.ini` nella web root** con `allow_url_include` attivo o un `auto_prepend_file` sconosciuto (un modo noto per tenere attivo un malware; quello del firewall di Wordfence è riconosciuto): high. `display_errors` attivo: medium;
- **`DISALLOW_FILE_EDIT` non impostato:** chi ottiene un account amministratore può scrivere PHP dall'editor di temi e plugin della bacheca. È low. Bedrock lo imposta già.

### Database

Molti attacchi non lasciano file: modificano il database. Il controllo `database` si collega come `admin-users`, in sola lettura e con le credenziali della configurazione del sito, e cerca:

- **Indirizzi del sito cambiati.** `home` (dove vanno i visitatori) e `siteurl` (dove sta WordPress), di ogni sito e sottosito, confrontati con un riferimento registrato alla prima scansione. Cambiarli è il modo più rapido per dirottare un sito verso quello dell'attaccante. Un cambio legittimo (nuovo dominio, passaggio a HTTPS) si approva con `wpatrol approve <sito>`.
- **Codice iniettato** nelle opzioni (widget, impostazioni dei temi, codici di tracciamento) e nei contenuti (articoli, pagine, prodotti). Le firme sono precise: JavaScript offuscato (`eval(atob(…))`, `document.write(unescape(…))`, codice "packed", nomi di variabili `_0x…` di javascript-obfuscator, lunghe sequenze di `String.fromCharCode`), script caricati da indirizzi IP, iframe nascosti, redirect che dipendono da referrer, user agent o cookie, e backdoor PHP salvate nelle opzioni (con le firme di `content-malware`). Google Analytics, Tag Manager (iframe nascosto compreso), pixel di Facebook, embed e widget di chat non vengono segnalati. Le cache (`_transient_*`), le revisioni e il cestino sono esclusi. Il database filtra già le righe candidate, quindi il controllo pesa poco anche su siti grandi.
- **Dati dei page builder** in `postmeta`: Elementor (anche il Custom Code), Beaver Builder, Bricks, Oxygen, Breakdance, Themify, Cornerstone. Vengono lette solo le righe con le loro chiavi, grazie all'indice su `meta_key`: su WooCommerce `postmeta` conta milioni di righe, ma quelle dei page builder sono una per pagina. I dati in JSON (Elementor, Breakdance, Oxygen) vengono decodificati prima del controllo, perché lì l'HTML è scritto con gli escape. Divi e WPBakery salvano nel contenuto della pagina, già controllato.
- **Eventi cron** (WP-Cron, l'opzione `cron`). Un malware può registrare un evento che lo reinstalla ogni ora dopo una pulizia. Gli hook dei plugin non sono dichiarati da nessuna parte, quindi wpatrol non li giudica: cerca il nome di ogni hook nei file PHP dei posti dove i plugin non stanno.
  - Se l'hook compare in un file di `uploads` o tra i file della cartella `wp-content` che non sono drop-in, il problema è high, anche alla prima scansione.
  - Se compare in un mu-plugin o in un drop-in (`object-cache.php`, `advanced-cache.php`…), è medium, ma solo quando l'hook è nuovo rispetto al riferimento. La prima scansione registra gli hook presenti; un hook nuovo e legittimo si approva con `wpatrol approve <sito>`.
  - Un hook che non compare in nessun file non fa nulla, perché il plugin che lo gestiva non c'è più, e non viene segnalato.
  - Negli argomenti degli eventi si cercano le stesse firme del codice iniettato.
- **Plugin attivi sospetti.** Una voce di `active_plugins` che punta fuori dalla cartella dei plugin fa caricare a WordPress quel file a ogni richiesta: high. Un plugin attivo che non esiste più su disco è un residuo innocuo: low.

Le segnalazioni sul codice iniettato indicano la riga (opzione o articolo) e un estratto: il codice va rimosso dal database, e va trovata la causa (di solito un plugin vulnerabile o una password rubata).

Gli altri metadati (`postmeta` fuori dai page builder, `usermeta`, `termmeta`) non vengono controllati.

### Salute del database

Il controllo `db-health` misura il database a ogni scansione e confronta ogni sito con **la propria storia**, senza soglie fisse: lo stesso numero di utenti è normale per un negozio e anomalo per un blog. La storia, un campione al giorno per 60 giorni, sta nella cartella di stato (`db-history/`).

**Segnali di sicurezza** (medium). Sono una crescita insolita in un giorno di:
- utenti: registrazioni in massa da bot;
- articoli e pagine pubblicati: spam SEO;
- opzioni: malware o plugin difettosi.

È insolita una crescita che supera il minimo (50 utenti, 50 articoli, 500 opzioni) e che è più di **5 volte la crescita giornaliera più alta delle ultime 4 settimane**. Si usa la più alta, non la media: i saldi, le campagne e gli import del mese scorso fanno parte del normale per quel sito. Il giorno dopo un import la soglia si alza di conseguenza.

Il controllo inizia a giudicare dopo 7 giorni di storia. I giorni senza scansioni dividono la crescita. La segnalazione indica il giorno e ha lo stesso testo per tutte le scansioni di quel giorno: si riceve una notifica al giorno finché la crescita continua, poi si risolve da sola.

**Salute** (low, categoria manutenzione: visibile solo al livello 5), con il rimedio:
- opzioni in **autoload** oltre 800 KB, la soglia del Site Health di WordPress, con le tre più grandi;
- più di 1.000 **transient scaduti**;
- più di 100.000 azioni completate, fallite o annullate nella coda di **Action Scheduler** (WooCommerce);
- più di 10.000 **revisioni**, oltre tre per articolo o pagina pubblicati;
- più di 10.000 righe di `postmeta` o `commentmeta` **orfane**, cioè di contenuti cancellati. Questa query legge tutta la tabella, quindi gira una volta alla settimana e solo per tabelle fino a 3 milioni di righe.

I numeri sono indicati per ordine di grandezza ("more than 10,000"), così una segnalazione non cambia a ogni scansione.

**Tabelle** cresciute in modo insolito, più di 100 MB in un giorno con la stessa regola: info.

**Carico.** Ogni scansione esegue conteggi su tabelle piccole (utenti, opzioni), un conteggio di `posts` per tipo e stato, coperto dall'indice, e una lettura di `information_schema`. Il resto di `postmeta` non viene letto. Il controllo si esclude per sito con [`skip`](#escludere-un-controllo-su-alcuni-siti).

### Software obsoleto o abbandonato

Anche senza vulnerabilità note, il software che non riceve più correzioni è un rischio. Il controllo `outdated` usa le API pubbliche di wordpress.org (risposte in cache per 20 ore nella cartella di stato) e la configurazione di PHP-FPM:

- **WordPress con correzioni di sicurezza non installate** (es. 6.4.2 quando sul ramo 6.4 è uscita la 6.4.14): high, con la versione a cui aggiornare. L'ultima release di un ramo vecchio, che riceve ancora le correzioni, è low.
- **Plugin chiusi su wordpress.org:** non riceveranno più aggiornamenti. È high se il motivo è un problema di sicurezza (spesso mai corretto), medium per gli altri motivi. Vanno rimossi o sostituiti.
- **Plugin e temi abbandonati,** cioè non aggiornati dal loro autore da oltre due anni: low.
- **Aggiornamenti disponibili:** un elenco per sito, informativo.
- **PHP fuori supporto:** la versione che serve ogni sito si ricava dai pool PHP-FPM (RunCloud, Plesk, Debian/Ubuntu, Remi), dal nome del pool, dai percorsi che contiene o dall'utente. Una versione senza più correzioni di sicurezza è medium, una a meno di 90 giorni dalla fine è low. Le date di fine supporto sono quelle di php.net e vengono aggiornate con le release di wpatrol. Senza root i pool spesso non sono leggibili e il controllo di PHP salta in silenzio.

I plugin e i temi premium non sono su wordpress.org e non vengono considerati, salvo dal controllo delle vulnerabilità.

### Vulnerabilità note

Il controllo `vulnerabilities` fa l'inventario di ogni sito (versione del core, plugin e temi con le versioni lette dalle loro intestazioni, come fa WordPress) e lo confronta con il feed delle vulnerabilità di **Wordfence Intelligence**.

**Attivazione.** Il feed è gratuito ma richiede una chiave API: crea un account su wordfence.com e genera la chiave nella sezione Wordfence Intelligence, poi aggiungila alla configurazione:

```yaml
vulnerabilities:
  wordfence_api_key: ...
```

Senza chiave il controllo non gira e la scansione lo ricorda con una nota.

**Cosa segnala.** Una segnalazione per ogni plugin, tema o core vulnerabile, anche quando le vulnerabilità sono più di una. Riporta la più grave (titolo, CVE, punteggio CVSS), quante sono in tutto, la **versione da installare per correggerle tutte** e il link alla scheda su wordfence.com. Se una vulnerabilità non ha ancora una correzione, il messaggio dice di rimuovere o sostituire il plugin.
- **Gravità** dal punteggio CVSS: critical da 9, high da 7, medium da 4 (e senza punteggio), low sotto.
- **Plugin e temi disattivati** (se il database è leggibile, come per `admin-users`): un livello in meno, perché i loro file restano spesso raggiungibili dal web. Nei multisite non si abbassa la gravità.
- Le versioni si confrontano come fa `version_compare` di PHP, verificato su migliaia di coppie, e si tiene conto delle correzioni portate su rami vecchi (es. il core 6.0.7).

**Aggiornamento del feed, separato dalle scansioni.** Il feed pesa oltre 120 MB e Wordfence consente di scaricarlo **una volta ogni 30 minuti per chiave**. Per questo non viene scaricato durante le scansioni, che sugli stessi orari partono insieme su tutti i server, ma da un piccolo job orario installato da `wpatrol schedule install`:
- il job (`wpatrol vulnerabilities update`) gira **ogni ora a un minuto diverso per ogni server**, ricavato dall'identificativo della macchina (`/etc/machine-id`), quindi i server si distribuiscono nell'ora da soli, senza configurazione;
- scarica solo quando la copia ha più di un giorno, quindi quasi sempre non fa nulla. Ogni server scarica circa una volta al giorno: con un limite di 48 download al giorno per chiave, **la stessa chiave basta per decine di server**;
- se Wordfence risponde 429 (un altro server con la stessa chiave ha appena scaricato), il job si annota l'ora indicata, intanto si usa la copia esistente (fino a una settimana) e riprova all'ora successiva. Non è un errore e il servizio non risulta "failed";
- le scansioni usano la copia locale. Scaricano solo se il job non è installato o se il server non ha ancora nessuna copia.

```zsh
sudo wpatrol vulnerabilities update           # aggiorna adesso, se la copia ha più di un giorno
sudo wpatrol vulnerabilities update --force   # scarica comunque (rispettando l'eventuale attesa)
```

**Feed e privacy.** Il feed viene scaricato al massimo una volta al giorno e tenuto in `vulnerabilities.gob` nella cartella di stato. Se il download fallisce si usa la copia esistente fino a una settimana. Il feed completo pesa oltre 100 MB, ma viene letto un record alla volta: la memoria usata resta intorno ai 30 MB. wpatrol **non invia a Wordfence nulla** sui siti: scarica l'intero feed e fa il confronto sul server. I dati sulle vulnerabilità sono di Wordfence Intelligence (Defiant Inc.), secondo le sue [condizioni d'uso](https://www.wordfence.com/wordfence-intelligence-terms-and-conditions/).

### Amministratori

Il controllo `admin-users` legge dal database gli utenti che possono prendere il controllo del sito e li confronta con un **riferimento approvato**.

**Chi conta come amministratore.** Chi ha il ruolo `administrator`, e chiunque abbia, tramite il ruolo o direttamente, un permesso che consente di eseguire codice o di creare e promuovere utenti: `manage_options`, `edit_users`, `create_users`, `promote_users`, `install_plugins`, `upload_plugins`, `edit_plugins`, `activate_plugins`, `install_themes`, `upload_themes`, `edit_themes`, `edit_files`, `update_core`, `unfiltered_upload` e i permessi di rete dei multisite. Così viene scoperto anche chi dà a un ruolo innocuo i permessi di un amministratore senza creare amministratori nuovi. Gli shop manager di WooCommerce non vengono contati, perché WooCommerce permette loro di modificare solo i clienti. Il database mostra anche gli amministratori che un malware nasconde dalla lista utenti del pannello.

**Multisite.** Vengono controllati i super amministratori della rete e gli amministratori di ogni sottosito, con i ruoli di ciascun sottosito. I sottositi cancellati sono esclusi. Come fa WordPress, un'installazione è multisite se la configurazione lo abilita (costante `MULTISITE` in `wp-config.php`, o in `config/application.php` per Bedrock e Radicle). Le tabelle del multisite rimaste nel database di un sito che in passato era una rete non contano.

**Come funziona.**
1. **Prima verifica:** gli amministratori attuali diventano il riferimento e arriva una segnalazione con il loro elenco, da controllare una volta. Spesso è già lì che si scoprono account dimenticati.
2. **Modifiche:** ogni modifica (nuovo amministratore, email o login cambiati, ruolo con nuovi permessi, amministratore rimosso) diventa una segnalazione che indica il comando per approvarla. Viene notificata una volta sola, ma ricompare in ogni scansione e nel riepilogo finché non viene approvata.
3. **Approvazione:** `wpatrol approve <sito>` (o `--all` per tutti i siti del server) mostra le differenze, chiede conferma (`--yes` per gli script) e registra la situazione attuale come nuovo riferimento, insieme alle altre modifiche in attesa (indirizzi del sito, plugin e temi). `wpatrol admins approve` fa lo stesso solo per gli amministratori.

**Application password.** Un attaccante che entra come amministratore spesso si crea un'application password: dà accesso alle API REST senza la password e sopravvive al suo cambio. Le application password degli amministratori fanno parte del riferimento, e una nuova è high, con nome e data di creazione, finché non viene approvata. Quelle esistenti al primo controllo (o all'aggiornamento di wpatrol) entrano nel riferimento senza segnalazioni.

**Autenticazione a due fattori.** Per ogni sito wpatrol elenca gli amministratori senza 2FA configurata con uno dei plugin riconosciuti: Two Factor, Solid Security, WP 2FA, Wordfence Login Security. È low, categoria igiene: si vede al livello 5. Con un altro plugin di 2FA la segnalazione è un falso positivo: si può nascondere con un pattern in `ignore`, oppure chiedere di aggiungere il plugin.

Nei deploy con Deployer o Capistrano il riferimento resta valido da una release all'altra. I riferimenti sono in `admins.json` nella cartella di stato (`/var/lib/wpatrol`), con login ed email degli amministratori.

Un'approvazione automatica per dominio email (es. "approva chi ha un indirizzo @miodominio") non c'è di proposito: WordPress non verifica le email, e chi crea un amministratore può dargli l'indirizzo che vuole.

**Credenziali del database.** wpatrol le legge, senza eseguirle:
- da `wp-config.php` (anche se sta una cartella sopra la web root), seguendo gli `include`/`require` con percorso fisso, come un file di segreti fuori dalla web root;
- dal `.env` di Bedrock e Radicle (`DB_NAME`, `DB_USER`, `DB_PASSWORD`, `DB_HOST`, `DB_PREFIX` oppure `DATABASE_URL`);
- `getenv()` e `env()` vengono risolti con il `.env` accanto alla configurazione o nel progetto.

Sono rispettati `$table_prefix`, `CUSTOM_USER_TABLE` e `CUSTOM_USER_META_TABLE`.

`DB_HOST` si interpreta come fa PHP: `localhost` usa il socket (cercato nei percorsi standard di MySQL e MariaDB), poi `host:porta`, `host:/percorso/socket`, IPv6 tra parentesi quadre e il prefisso `p:`. La connessione è cifrata quando il server lo supporta, come richiedono i database gestiti dei provider cloud. Il certificato viene verificato se la configurazione indica una CA (`MYSQL_SSL_CA`), come fa WordPress.

**Quando il controllo non può girare** lo dice, con il motivo, invece di saltare il sito:
- credenziali prese da variabili d'ambiente del server web o di PHP-FPM;
- configurazioni diverse per ambiente (`DB_NAME` definito più volte con valori diversi) o valori calcolati;
- database non raggiungibile, per esempio un host visibile solo dai container Docker;
- credenziali rifiutate;
- HyperDB/LudicrousDB (configurazione in `db-config.php`) e SQLite non sono supportati.

### Dump, archivi e copie della configurazione

Tutto ciò che sta nella web root può essere scaricato dal browser, a meno che il server web non lo blocchi. Di default wpatrol non fa richieste HTTP ai siti, quindi non sa se un file è davvero raggiungibile: lo segnala in base al nome e alla posizione. I controlli HTTP opzionali lo verificano. I file vengono letti solo in due casi, per distinguere i casi gravi da quelli innocui: le copie di `wp-config.php` (per vedere se contengono `DB_PASSWORD`) e i `.sql` dentro plugin e temi.

- **Plugin e temi** contengono spesso archivi (contenuti demo) e schemi `.sql` (LiteSpeed Cache, per esempio), quindi lì gli archivi sono ignorati e un `.sql` viene segnalato solo se è un dump vero. Si riconosce dall'intestazione di mysqldump, MariaDB, phpMyAdmin o Adminer, oppure dai nomi delle tabelle di WordPress, anche dentro un `.gz` o un `.bz2`. `vendor/`, `node_modules/`, cache e cartelle temporanee degli aggiornamenti sono escluse.
- **In `uploads`** gli archivi vengono spesso caricati apposta per essere scaricati (un catalogo, un press kit), quindi vengono segnalati solo i formati dei programmi di backup (`.wpress`, `.jpa`, `.daf`) e gli archivi con nomi da backup (`backup`, `dump`, `db`, `sql`, `public_html`, `httpdocs`…, oppure esattamente `wordpress.zip`). Le cartelle in cui i plugin tengono gli archivi che distribuiscono non vengono considerate: i pacchetti di SatisPress (`satispress-*`) e i prodotti scaricabili di WooCommerce (`woocommerce_uploads`), Easy Digital Downloads (`edd`) e Download Monitor (`dlm_uploads`). I dump `.sql` sono segnalati sempre, ovunque.
- **Cartelle dei plugin di backup**: si proteggono con un `.htaccess`, che però Apache legge e nginx ignora. Su nginx i backup sono scaricabili da chiunque indovini il nome. Il finding è low: si vede dal livello 4. Il rimedio migliore è salvare i backup su uno storage esterno (S3, Google Drive…) invece che sul server, oppure negare la cartella nella configurazione del server web.
- I file compressi delle risorse web (`style.css.gz`, `sitemap.xml.gz`) e i modelli (`.env.example`) non vengono segnalati.
- Un `.env` in una cartella di test di un plugin o di un tema (`tests/`, `testenv/`, `fixtures/`…) appartiene a una libreria ed è uguale per tutti i siti, come `dependencies/colinmollenhour/credis/testenv/.env` di Redis Object Cache: low invece di critical. Non contiene segreti del sito, ma il web server può comunque servirlo.
- Una seconda installazione di WordPress in una sottocartella viene controllata come sito a sé.

### Controlli HTTP (opzionali)

Gli altri controlli giudicano i file dal nome e dalla posizione. Il controllo `http` chiede al server web cosa serve davvero. Un backup protetto da `.htaccess` è innocuo con Apache e scaricabile con nginx. Una regola di nginx può invece negare un file che sembra esposto. È disattivato di default; si attiva nella configurazione:

```yaml
http:
  enabled: true
  # connect_to: 127.0.0.1
  # probes: false
```

Per ogni sito fa una ventina di richieste al massimo, una alla volta, tutte GET e nessuna che modifichi qualcosa. L'indirizzo è quello del sito principale, come lo usa WordPress: `WP_HOME` se la configurazione lo definisce (`wp-config.php`, o il `.env` di Bedrock e Radicle), altrimenti `home` dal database:

- **File segnalati** da `sensitive-files` (dump, archivi, copie della configurazione, `.env`, un file di ogni cartella di backup) e da `hardening` (`debug.log`, `.git/HEAD`). Si scaricano solo i primi 1024 byte. Se il server li serve, la gravità sale di un livello, almeno a high, e il messaggio dice dove si scaricano. Se li nega (403, 404, redirect, una pagina HTML al posto del file) scende a low: il file resta comunque una copia da togliere dal server. Le copie di `wp-config.php` contenenti la password non vengono richieste.
- **PHP in `uploads`:** si richiede un file `.php` inesistente (nessun file viene creato). Se risponde PHP-FPM (`File not found.`, `No input file specified`), il server passa a PHP anche i file di `uploads`: un PHP caricato lì verrebbe eseguito. È medium. Se il server controlla l'esistenza del file prima di passarlo a PHP, la prova non dice nulla e non viene segnalato niente.
- **Elenco delle cartelle** attivo su `uploads/`: medium.
- **XML-RPC** attivo e **nomi utente** elencabili tramite la REST API o `?author=1`: low. Sono prove disattivate di default e si attivano con `probes: true`, perché i filtri di fail2ban e i plugin firewall (WP fail2ban, Wordfence…) le scambiano per un attacco. Sono anche il comportamento predefinito di WordPress: categoria igiene, livello 5.

Prima di tutto wpatrol scarica il `style.css` di un tema e lo confronta con il file su disco. Se non coincidono, l'indirizzo non serve questa installazione: il dominio può puntare a un altro server, per esempio dopo una migrazione. In quel caso non viene abbassato nulla e il sito compare tra i controlli non riusciti. Un sito protetto da password (401) viene saltato senza segnalazioni. Il messaggio dice cosa ha risposto il server: un redirect da `http://` allo stesso indirizzo in `https://` vuol dire che il sito è servito in https mentre il suo indirizzo in WordPress (Impostazioni → Generali) è ancora `http://`, da aggiornare.

**fail2ban e firewall.** Le richieste partono dal server su cui gira wpatrol. Per i siti ospitati su quel server arrivano quindi dal suo **IP pubblico**, e tutte dallo stesso indirizzo in pochi minuti. Una jail di fail2ban (`wordpress`, `nginx-botsearch`…) o un plugin firewall può bannare l'IP del server stesso. Ci sono due rimedi:
- aggiungere gli indirizzi del server a `ignoreip` in `/etc/fail2ban/jail.local`, e agli indirizzi consentiti dei plugin firewall. Conviene farlo comunque, perché anche WordPress fa richieste a se stesso (WP-Cron, Site Health) da quell'indirizzo:
  ```ini
  [DEFAULT]
  ignoreip = 127.0.0.1/8 ::1 <IP pubblico del server>
  ```
  poi `sudo fail2ban-client reload`. Un IP già bannato si sblocca con `sudo fail2ban-client set <jail> unbanip <IP>`;
- `connect_to: 127.0.0.1`: le richieste arrivano da `127.0.0.1`, che fail2ban ignora di default.

**IP riservati o flottanti dei provider cloud (e NAT simili).** Se il dominio punta a un indirizzo che il provider instrada verso il server (un IP riservato, flottante o elastico), le richieste del server a se stesso escono, passano dalla rete del provider e rientrano con l'origine riscritta (*hairpin NAT*): non arrivano da un indirizzo del server ma da un indirizzo interno del provider, per esempio `10.x.x.x`. È quell'indirizzo che fail2ban banna, e da quel momento il server non raggiunge più i propri siti: nemmeno WP-Cron e Site Health. Non si ricava dai metadata: si vede nei log di nginx dopo una richiesta del server a un proprio sito (`curl -sI https://<sito>`), oppure con `tcpdump`. Va aggiunto a `ignoreip`; in alternativa `connect_to: 127.0.0.1` evita del tutto il giro.

Con Cloudflare o un'altra CDN le richieste passano da lì, quindi wpatrol vede quello che vede un visitatore, cache compresa. `connect_to` manda invece le richieste a un indirizzo scelto, per esempio `127.0.0.1` per interrogare direttamente il server web locale. Il nome del sito resta usato per TLS e per l'header `Host`.

### File PHP legittimi in `uploads`

Alcuni plugin scrivono file PHP in `uploads`. wpatrol riconosce e non segnala questi casi:
- **file senza tag PHP**, che PHP stampa come testo senza eseguire nulla (per esempio l'`index.php` di QuoteUp con la sola scritta "Sorry you don't have access");
- **file di dati protetti da `exit`**: file la cui prima istruzione è un `exit` o `die` incondizionato, come quelli in cui Sucuri e Smush salvano impostazioni e log (`<?php exit(0); ?>` seguito dai dati). Dopo quell'istruzione non viene eseguito nulla;
- **classi generate da Redux Framework** in `uploads/redux/` (controlli del customizer, compatibilità delle estensioni);
- **file di protezione**: `index.php` che contengono solo commenti ("Silence is golden"), `exit`/`die`, una risposta 403 o il controllo su `ABSPATH`;
- **template Twig compilati**, come la cache di WPML (`uploads/cache/wpml/twig/...`);
- **file di soli dati**, come il `charmap.php` delle icone di alcuni page builder: solo assegnazioni di valori letterali, senza chiamate a funzioni, include o interpolazione di variabili nelle stringhe;
- **archivi** (`.zip`, `.tar.gz`, `.pdf` e simili) che contengono sorgenti PHP, per esempio i pacchetti di SatisPress: il web server non li esegue.

Un file viene comunque segnalato se contiene costrutti tipici del malware (`eval`, `system`, `base64_decode`, `$_POST` e simili), anche quando somiglia a uno dei casi sopra. I commenti vengono rimossi rispettando le stringhe, così un `//` dentro una stringa non può nascondere il codice che lo segue.

Alcuni file contengono per scelta codice scritto dagli amministratori del sito, per esempio le funzioni personalizzate di WP All Import (`uploads/wpallimport/functions.php`). Vengono segnalati come info, e diventano high solo se contengono costrutti sospetti.

Per tutti gli altri file che sai essere legittimi, c'è la lista `ignore` nella configurazione:

```yaml
ignore:
  - wp-content/uploads/my-plugin-cache/**                       # in qualsiasi sito
  - /home/acme/webapps/shop/wp-content/uploads/legacy/tool.php  # un file preciso
```

I pattern senza `/` iniziale valgono a qualsiasi profondità, e `**` indica qualsiasi numero di cartelle. Nei siti pubblicati con Deployer o Capistrano un percorso si può scrivere passando da `<app>/current`, che non cambia a ogni deploy. I problemi ignorati non vengono mostrati né notificati, ma la scansione dice quanti sono.

Note:
- **Nomi troncati.** `wp core download` di WP-CLI fino alla 2.12 estrae il `.tar.gz` di WordPress con `PharData` di PHP, che legge solo i primi 100 caratteri del nome ([WordPress Trac #65320](https://core.trac.wordpress.org/ticket/65320)). Da WordPress 7 alcuni file in `wp-includes/php-ai-client/` hanno percorsi più lunghi: finiscono su disco con il nome tronco e il file vero manca. wpatrol li riporta in un'unica segnalazione, con il numero di file e la soluzione: reinstallare il core con `wp core update --force --version=<versione>`, che usa lo `.zip` e funziona con qualunque WP-CLI, poi cancellare le copie troncate (le elenca `wp core verify-checksums` come "File should not exist"). La correzione di WP-CLI è per ora solo nella build nightly (`wp cli update --nightly`): fino al rilascio successivo alla 2.12 conviene non usare `wp core download` per WordPress 7. Le copie troncate rimaste accanto ai file veri vengono raggruppate in una segnalazione low.
- **Siti pubblicati con Deployer o Capistrano** (`<app>/releases/<n>` con il link `<app>/current`): viene controllata solo la release puntata da `current`, mentre le precedenti compaiono tra i percorsi non controllati. Il sito prende il nome dell'applicazione, non il numero della release, e un deploy non notifica di nuovo i problemi aperti: vengono riconosciuti tramite `<app>/current`. `deploy.php` (la ricetta di Deployer) e `cachetool.phar` nella radice sono segnalati come low.
- **`.htaccess` "a lista bianca".** Alcuni malware scrivono in ogni cartella un `.htaccess` che vieta tutti i file PHP tranne un lungo elenco, in cui mescolano nomi veri di WordPress con i propri (`gbb.php`, `zshop.php`, `wp-stylesheet.php`…). wpatrol lo riconosce come critical ed elenca i nomi permessi che non fanno parte di WordPress: sono le probabili backdoor da cercare.
- **Direttive pericolose negli `.htaccess`.** I redirect vengono segnalati solo quando una condizione nomina un motore di ricerca e l'indirizzo non è uno di quelli del sito (`www` e sottodomini compresi); la protezione dall'hotlink, i bot bloccati e i proxy per i crawler (`[P]`, servizi di prerender) no. L'indirizzo del sito è `WP_HOME` oppure, solo quando c'è un redirect di questo tipo da giudicare, quelli nel database; se non si possono leggere, la segnalazione lo dice ed è medium. I nomi si cercano nel testo della condizione, che non viene eseguita: i travestimenti comuni (`go+gle`) sono riconosciuti, quelli più contorti possono sfuggire, e una condizione che non si riesce a capire viene segnalata come tale, medium. I loader di Wordfence, All In One WP Security e NinjaFirewall sono riconosciuti dal nome, tranne nelle cartelle temporanee e in `uploads`; ogni altro file ha la sua segnalazione, così se ne può ignorare uno solo. `AddType application/x-httpd-php .html` viene segnalato come ogni altra estensione non PHP: se è voluto, ignora la segnalazione. nginx ignora gli `.htaccess`, ma un file con queste direttive è un segno di compromissione anche lì. Di un file oltre 1 MB si leggono solo l'inizio e la fine, e la scansione lo elenca tra ciò che non è stato controllato.
- **Gruppi di file.** I file `.listing` lasciati da `wget` quando un sito viene copiato via FTP diventano un'unica segnalazione low. Gli `.htaccess` presenti in molte sottocartelle del core diventano un'unica segnalazione high, perché è il comportamento tipico di alcuni malware che bloccano tutti i file tranne i propri; uno o due in `wp-admin`/`wp-includes` restano info.
- **`wp-config-sample.php` modificato**: low, perché WordPress non lo carica mai; critical se contiene costrutti sospetti.
- **File noti nella radice.** Il loader del firewall di Wordfence (`wordfence-waf.php`) non viene segnalato se il contenuto è quello atteso, cioè l'inclusione di `wordfence/waf/bootstrap.php`. Un file con lo stesso nome ma con altro codice viene segnalato.
- Temi e plugin inclusi nel pacchetto di WordPress (`wp-content`) non vengono confrontati: si aggiornano o si eliminano indipendentemente dal core.
- `readme.html`, `license.txt` e gli altri file nella radice del core spesso vengono cancellati per scelta: se mancano non viene segnalato nulla.
- Quando un tipo di problema compare molte volte sullo stesso sito, vengono elencati i primi 25 casi e il resto viene riassunto in una sola riga.
- I checksum vengono scaricati da `api.wordpress.org` una volta per ogni combinazione di versione e lingua.

## Configurazione

wpatrol legge `/etc/wpatrol/config.yaml`, se esiste; con `--config` si indica un altro file. Le opzioni passate da riga di comando (`--root`, `--exclude`, `--max-depth`) hanno la precedenza sul file.

```zsh
wpatrol config example | sudo tee /etc/wpatrol/config.yaml   # esempio commentato
sudo chmod 600 /etc/wpatrol/config.yaml                     # contiene segreti
sudo wpatrol config check                                     # valida e mostra le impostazioni
```

Una chiave scritta male è un errore, non un'impostazione ignorata in silenzio. Se il file contiene segreti ed è leggibile da altri utenti, wpatrol lo segnala.

### Escludere un controllo su alcuni siti

Alcuni siti non possono superare un controllo per ragioni note. Il caso tipico è un database raggiungibile solo dai container, o credenziali messe nelle variabili d'ambiente di PHP-FPM. Senza esclusioni, a ogni scansione quei controlli risultano "non eseguiti" e, se non ci sono altri problemi, la scansione esce con codice 2. `skip` li esclude:

```yaml
skip:
  - check: admin-users
    sites: [docker-site, /home/acme/webapps/legacy]
    reason: database raggiungibile solo dai container
  - check: database
    sites: [docker-site, /home/acme/webapps/legacy]
  - check: db-health
    sites: [docker-site, /home/acme/webapps/legacy]
```

- **`check`** è l'identificativo di un controllo, come nella tabella dei [Controlli](#controlli). Un nome sbagliato è un errore della configurazione. Il database lo usano tre controlli, `admin-users`, `database` e `db-health`: per un sito senza accesso al database vanno esclusi tutti e tre. `content-malware` e `uploads-php` vi si collegano solo per conoscere gli indirizzi di un sito il cui `.htaccess` ha un redirect sospetto.
- **`sites`** accetta il nome del sito come lo mostra `wpatrol sites` oppure un percorso. Il percorso vale per la web root, per la radice del progetto o per una cartella sopra di esse: `/home/acme/webapps/legacy` vale per ogni release di Deployer. Un nome che non corrisponde a nessun sito produce un avviso nella scansione, perché di solito è un errore di battitura o un sito che non c'è più.
- **`reason`** è facoltativo e compare nell'output.

Gli esclusi non spariscono in silenzio: la scansione li elenca in fondo come "excluded by the configuration", il riepilogo periodico ne riporta il numero e l'evento `scan` il conteggio. I problemi già notificati di un controllo escluso risultano risolti.

Per non segnalare singoli file si usa `ignore` (vedi [File PHP legittimi in `uploads`](#file-php-legittimi-in-uploads)). Per non controllare affatto un sito si usa `discovery.exclude`.

Le opzioni, tutte facoltative:

| Opzione | Default | Cosa fa |
|---|---|---|
| `server_name` | hostname | Nome del server nelle notifiche |
| `level` | `3` | Cosa mostrano scansioni e notifiche, da 1 (segni di un attacco) a 5 o `max` (tutto): vedi [Livelli](#livelli) |
| `state_dir` | `/var/lib/wpatrol` (`~/.local/state/wpatrol` senza root) | Dove wpatrol ricorda problemi notificati, riferimenti approvati e cache |
| `discovery.roots` | `/home`, `/var/www`, `/srv` (la home senza root) | Cartelle in cui cercare le installazioni |
| `discovery.exclude` | nessuna | Prefissi di percorso da saltare |
| `discovery.max_depth` | 8 | Profondità massima della ricerca |
| `ignore` | nessuno | Pattern glob dei percorsi da non segnalare (senza `/` iniziale valgono a qualsiasi profondità) |
| `notify.*` | | Canali e frequenza delle notifiche: vedi [Notifiche](#notifiche) |
| `vulnerabilities.wordfence_api_key` | nessuna | Attiva il controllo delle vulnerabilità note: vedi [Vulnerabilità note](#vulnerabilità-note) |
| `skip` | nessuno | Controlli da non eseguire su alcuni siti: vedi [Escludere un controllo su alcuni siti](#escludere-un-controllo-su-alcuni-siti) |
| `events.file` | nessuno | File degli eventi in JSON, una riga per evento, per Wazuh e altri SIEM: vedi [Eventi e Wazuh](#eventi-e-wazuh) |
| `events.syslog` | `false` | Invia gli stessi eventi anche a syslog/journald |
| `reports.dir` | `/var/log/wpatrol/reports` (`~/.local/state/wpatrol/reports` senza root) | Dove vengono conservati i risultati completi delle scansioni: vedi [Risultati completi delle scansioni](#risultati-completi-delle-scansioni) |
| `reports.max_age` | `90d` | Per quanto tempo vengono conservati, in giorni (`30d`) o ore (`720h`), al massimo `3650d`; `0` non ne salva nessuno |
| `http.enabled` | `false` | Attiva i controlli HTTP: vedi [Controlli HTTP](#controlli-http-opzionali) |
| `http.connect_to` | indirizzo del DNS | Manda le richieste HTTP a questo indirizzo (per esempio `127.0.0.1`, senza porta), mantenendo il nome del sito per TLS e `Host` |
| `http.probes` | `false` | Aggiunge le prove su XML-RPC e sull'elenco degli utenti, che fail2ban e i plugin firewall scambiano per un attacco |
| `malware_rules.paths` | nessuno | File o cartelle di regole YARA aggiunte alle firme dei malware: vedi [Regole YARA esterne](#regole-yara-esterne) |
| `malware_rules.disable` | nessuno | Nomi o pattern (`SUSP_*`) di regole da non segnalare mai |
| `update.auto` | `off` | Release installate dal job giornaliero di aggiornamento: `off`, `patch`, `minor`, `all` (vedi [Aggiornamenti automatici](#aggiornamenti-automatici)) |
| `update.delay` | `2d` | Da quanto una release deve essere pubblicata prima di essere installata automaticamente |

`wpatrol config example` stampa il file completo e commentato; `wpatrol config check` mostra le impostazioni in uso, controlli HTTP compresi.

## Notifiche

Con `wpatrol scan --notify` i problemi vengono inviati ai canali configurati in `notify`:

- **Discord**, tramite webhook (`notify.discord.webhook_url`). Un messaggio con un riquadro per sito, colorato in base alla gravità più alta.
- **Slack**, tramite incoming webhook (`notify.slack.webhook_url`). Un messaggio con un allegato per sito, colorato allo stesso modo.
- **Telegram**, tramite un bot (`notify.telegram`). Lo stesso contenuto, con l'emoji della gravità su ogni riga.
- **Email**, tramite SMTP (`notify.email`) con STARTTLS (porta 587), TLS (porta 465) oppure in chiaro verso un relay locale. Il messaggio è in testo semplice.
- **Email tramite Amazon SES** (`notify.ses`), usando l'API di SES invece di SMTP. Stesso contenuto dell'email SMTP.

I messaggi hanno limiti di spazio (Discord, ad esempio, 6.000 caratteri): quando i problemi sono troppi, le ultime righe di un sito o gli ultimi siti vengono tralasciati e il messaggio indica di eseguire `sudo wpatrol report` sul server, che mostra i [risultati completi](#risultati-completi-delle-scansioni) di quella scansione.

### Slack

Slack invia i messaggi a un canale tramite un *incoming webhook* di un'app Slack:

1. su [api.slack.com/apps](https://api.slack.com/apps) crea un'app ("From scratch") nel tuo workspace;
2. in **Incoming Webhooks** attivali, poi **Add New Webhook** e scegli il canale;
3. copia l'URL del webhook nella configurazione e provalo con `sudo wpatrol notify test`.

```yaml
notify:
  slack:
    webhook_url: https://hooks.slack.com/services/...
```

Una sola app può avere un webhook per ogni server, così un server si può escludere rimuovendo solo il suo webhook. Il testo preso dai siti (messaggi, percorsi, nomi dei siti) viene neutralizzato: non può menzionare `@channel` o utenti, né diventare un link.

### Telegram

wpatrol scrive su Telegram tramite un tuo bot, in una chat privata, un gruppo o un canale:

1. su Telegram scrivi a [@BotFather](https://t.me/BotFather), invia `/newbot` e scegli un nome: BotFather ti dà il **token** del bot;
2. aggiungi il bot al gruppo, oppure come amministratore al canale; per una chat privata, mandagli `/start`;
3. trova l'**ID della chat**: scrivi un messaggio nel gruppo (o pubblica nel canale), poi sul server
   ```sh
   curl -s "https://api.telegram.org/bot<token>/getUpdates"
   ```
   e prendi il numero dopo `"chat":{"id":` (negativo per gruppi e canali). Un canale pubblico si può indicare anche come `@nome`;
4. metti entrambi nella configurazione e provali con `sudo wpatrol notify test`.

```yaml
notify:
  telegram:
    bot_token: "123456789:AA..."
    chat_id: "-1001234567890"
    # thread_id: 42   # in un gruppo con argomenti: l'argomento (message_thread_id in getUpdates)
```

I messaggi sono in HTML, con l'emoji della gravità su ogni riga, perché non ci sono riquadri colorati; i rapporti lunghi vengono divisi in al massimo cinque messaggi. Il testo preso dai siti viene neutralizzato: non può diventare formattazione o link. Il token dà il controllo del bot: non compare mai negli errori, e la configurazione che lo contiene deve essere leggibile solo da root.

### Amazon SES

```yaml
notify:
  ses:
    region: eu-south-1
    from: wpatrol@example.com      # identità verificata in SES
    to: [you@example.com]
    # access_key_id: AKIA...       # solo fuori da AWS: vedi sotto
    # secret_access_key: ...
```

- **Sui server EC2** non servono chiavi nel file: basta associare all'istanza un ruolo IAM con il permesso `ses:SendEmail`, e wpatrol lo usa automaticamente.
- **Fuori da AWS** (per esempio un VPS di un altro provider) si indicano `access_key_id` e `secret_access_key` di un utente IAM dedicato con il solo permesso di invio. In alternativa valgono le variabili d'ambiente `AWS_ACCESS_KEY_ID` e `AWS_SECRET_ACCESS_KEY` o il file `~/.aws/credentials` di root.
- Il mittente deve essere un'identità verificata in SES (indirizzo o dominio). Finché l'account SES è in **sandbox**, anche i destinatari devono essere verificati.

Policy IAM minima:

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": "ses:SendEmail",
    "Resource": "arn:aws:ses:eu-south-1:<account-id>:identity/example.com"
  }]
}
```

SES si può usare anche tramite SMTP, con il canale `email`: host `email-smtp.<regione>.amazonaws.com`, porta 587 e le credenziali SMTP generate dalla console di SES.

Come funziona:
- **Ogni problema viene notificato una sola volta.** wpatrol ricorda cosa ha già inviato in `/var/lib/wpatrol/state.json` e alle esecuzioni successive manda solo le novità, più il numero di problemi nel frattempo risolti. Un problema resta lo stesso quando cambiano solo i dettagli: una vulnerabilità nota in più nello stesso plugin, un dump che è cresciuto. Viene notificato di nuovo quando diventa **più grave** di quanto sia mai stato.
- **Se l'invio fallisce non si perde nulla.** Lo stato viene salvato solo quando tutti i canali hanno ricevuto il messaggio, quindi alla prossima esecuzione i problemi vengono notificati di nuovo.
- **Livello e soglia.** Vengono notificati i problemi mostrati al [livello](#livelli) scelto. `notify.min_severity` (default `info`, cioè nessun filtro in più) può escludere anche i meno gravi tra questi. Con `notify.report_unchecked` (default attivo) vengono notificati anche i controlli che non è stato possibile eseguire.
- **Nessun falso "risolto".** Se un controllo fallisce su un sito, per esempio per un errore di rete, i problemi già notificati per quel controllo non vengono considerati risolti.

### Risultati completi delle scansioni

Ogni scansione dell'intero server, pianificata o lanciata a mano, salva i risultati completi in `/var/log/wpatrol/reports/` (`~/.local/state/wpatrol/reports/` senza root): tutti i problemi a ogni livello, i controlli che non sono riusciti a girare, i percorsi non scansionati. Vengono conservati per **90 giorni**, salvo diversa configurazione. `wpatrol report` li mostra come farebbe `scan`, senza rifare la scansione:

```zsh
sudo wpatrol report                                 # l'ultima scansione
sudo wpatrol report --list                          # le scansioni conservate, con i loro problemi
sudo wpatrol report scan-2026-12-29T03-17-42        # una scansione precedente
sudo wpatrol report --level max --severity high     # filtri, come per scan
sudo wpatrol report --json
```

- Un file JSON per scansione, con l'ora di inizio nel nome, leggibile solo da root (600, in una cartella con permessi 700): i messaggi possono contenere login ed email degli amministratori.
- `reports.dir` e `reports.max_age` cambiano dove e per quanto tempo:

  ```yaml
  reports:
    dir: /var/log/wpatrol/reports   # predefinito
    max_age: 90d                    # predefinito; 30d, 365d, 720h…; 0 non ne salva nessuno
  ```

  I report più vecchi di `max_age` vengono cancellati alla fine di ogni scansione. Un report occupa da pochi kB a qualche centinaio di kB, secondo il numero di siti e di problemi: con 35 siti e circa 500 problemi, due scansioni al giorno per 90 giorni occupano qualche decina di MB.
- Le scansioni parziali (`--root`, `--exclude`, `--max-depth`) non vengono salvate.
- Se un report non si può scrivere viene mostrato un errore, ma il codice di uscita della scansione non cambia.
- Con systemd, il servizio di scansione può scrivere in `/var/log/wpatrol` dalla 0.16.0: sui server dove la pianificazione era stata installata prima, eseguire una volta `sudo wpatrol schedule install`. Lo stesso vale per un `reports.dir` o un file di eventi indicati altrove: `schedule install` crea la cartella e permette al servizio di scriverci.

Gli eventi registrano cosa cambia da una scansione all'altra; i report sono la fotografia completa di ogni scansione.

**Campi di una segnalazione** nell'output JSON e nei report. Tutti, tranne quelli della prima riga, mancano quando sono vuoti:

| Campo | Cos'è |
|---|---|
| `severity`, `category`, `check`, `site`, `path`, `message` | Il problema, come mostrato nel terminale |
| `id` | L'identità del problema, la stessa a ogni scansione |
| `title` | Cosa fare o cosa non va, in poche parole, senza percorsi né indirizzi |
| `reason`, `fix` | Perché è importante e cosa fare |
| `command` | Un comando che lo risolve, quando ce n'è uno esatto (`chmod 640 …`) |
| `component`, `installed` | Il software interessato (`plugin/<slug>`, `theme/<slug>`, `core/wordpress`) e la sua versione |
| `fixed_in` | La versione che corregge tutte le vulnerabilità note; manca quando una non ha correzione |
| `cve`, `cvss`, `url` | Della vulnerabilità più grave: identificativo, punteggio, avviso |

Ogni sito in `sites` ha il suo `owner`, l'utente di sistema dei suoi file. Alcuni testi contengono nomi scelti da altri (plugin, file): vanno trattati come testo non fidato prima di mostrarli in una pagina.

### Eventi e Wazuh

Le notifiche dicono a una persona cosa è cambiato. Gli **eventi** sono la stessa informazione per una console come Wazuh, che li correla con gli altri eventi di sicurezza dei server, e sono anche il log di wpatrol. Si attivano nella configurazione:

```yaml
events:
  file: /var/log/wpatrol/events.json
  # syslog: true
```

A ogni scansione wpatrol aggiunge al file un oggetto JSON per riga:

- `scan`: il riepilogo della scansione (siti, problemi per gravità, controlli non riusciti, durata). Se smette di arrivare, wpatrol non sta girando;
- `finding.new` e `finding.resolved`: un problema nuovo o scomparso, con gravità, controllo, sito, percorso e messaggio. `id` è lo stesso in tutti gli eventi di un problema, nell'output JSON e nei report. Un problema che diventa più grave è di nuovo un `finding.new`, con lo stesso `id` e il `first_seen` originale. Gli eventi delle segnalazioni hanno anche l'`owner` del sito e i [campi](#risultati-completi-delle-scansioni) `title`, `reason`, `fix`, `command`, `url`, `component`, `installed`, `fixed_in`, `cve` e `cvss`, quando servono;
- `unchecked.new` e `unchecked.resolved`: un controllo che non è riuscito a girare su un sito, o che ha ripreso a funzionare.

```json
{"timestamp":"2026-11-12T03:17:42+01:00","app":"wpatrol","server":"web-01","version":"0.9.0","event":"finding.new","id":"3f1c9a5be07d42c68b1e90af","severity":"critical","check":"uploads-php","site":"/home/acme/webapps/shop","site_name":"shop","path":"/home/acme/webapps/shop/wp-content/uploads/2026/11/x.php","message":"PHP file in uploads","first_seen":"2026-11-12T03:17:42+01:00"}
```

- **Tutte le gravità**, non solo quelle notificate: i filtri si fanno nel SIEM. I problemi già noti non vengono ripetuti, come per le notifiche, ma in modo indipendente da esse: lo stato è in `events-state.json` nella cartella di stato. Un problema di un controllo che non è riuscito a girare non viene dato per risolto.
- **Rotazione**: oltre i 10 MB il file diventa `events.json.1` e ne viene creato uno nuovo; si tengono 3 copie. Il file è leggibile solo da root (600), perché i messaggi possono contenere login ed email degli amministratori.
- **Scansioni parziali** (`--root`, `--exclude`, `--max-depth`) non scrivono eventi: farebbero risultare risolti i problemi dei siti non controllati.
- Se il file non si può scrivere, la scansione termina con codice 2 e gli eventi vengono scritti alla scansione successiva.
- **`syslog: true`** manda gli stessi eventi a syslog (journald) con tag `wpatrol`, con la priorità della gravità (critical → `crit`, high → `err`, medium → `warning`, low → `notice`, il resto `info`). È utile se il SIEM raccoglie già syslog o journald.

**Con Wazuh**, sull'agent del server basta aggiungere a `/var/ossec/etc/ossec.conf` il file, nel formato JSON che Wazuh legge senza decoder dedicati:

```xml
<localfile>
  <log_format>json</log_format>
  <location>/var/log/wpatrol/events.json</location>
</localfile>
```

Sul manager vanno copiate le regole di esempio di [`contrib/wazuh/wpatrol_rules.xml`](contrib/wazuh/wpatrol_rules.xml) in `/var/ossec/etc/rules/`, poi si riavvia il manager. Le regole assegnano un livello in base alla gravità: critical 12 (da 12 Wazuh invia email per default), high 10, medium 7, low 4, problemi risolti 3, controlli non riusciti 5. Con `wazuh-logtest` si può provare una riga del file prima di attivarle. Gli ID 100700-100709 vanno cambiati se le regole locali li usano già.

### Riepilogo periodico e nuove versioni

Oltre ai problemi nuovi, `scan --notify` invia:
- **un riepilogo per server**, settimanale per default, con la prima scansione del giorno indicato in `summary_day` (lunedì). Contiene la versione di wpatrol, se è aggiornata, il numero di siti controllati, se la scansione è completa e i problemi ancora aperti. Nel canale diventa un inventario di tutti i server. **Se il riepilogo di un server non arriva, wpatrol lì non sta più girando.** Il primo riepilogo parte alla prima esecuzione, e conferma così che tutto funziona.
- **un avviso quando esce una nuova versione di wpatrol**, una sola volta per versione, con il comando per aggiornare.

```yaml
notify:
  update_check: true     # avviso di nuova versione
  summary: weekly        # weekly, daily oppure off
  summary_day: monday
```

`sudo wpatrol scan --notify --summary` invia il riepilogo subito, per esempio per provarlo. Il controllo della versione usa la stessa richiesta leggera di `self-update` e non fa mai fallire la scansione; nelle build di sviluppo non viene eseguito.

Per verificare la configurazione:

```zsh
sudo wpatrol notify test    # invia un messaggio di prova a ogni canale
```

Se un webhook di Discord o Slack o l'API di Telegram non sono raggiungibili, l'URL non compare negli errori, perché contiene il token di accesso.

### Heartbeat (dead man's switch)

Il riepilogo ti dice che wpatrol si è fermato solo se ti accorgi che non è arrivato. Con un **heartbeat** è un sistema di monitoraggio ad avvisarti, entro poche ore: dopo ogni scansione programmata wpatrol richiama un URL del monitor, e quando le chiamate smettono di arrivare (server spento, timer rotto, wpatrol in errore) il monitor dà l'allarme.

```yaml
heartbeat:
  url: https://kuma.example.com/api/push/TOKEN?status={status}&msg={message}&ping={duration_ms}
  # fail_url: ...   # dove segnalare una scansione fallita, se il monitor ha un URL a parte
```

- **Quando.** Dopo ogni `scan --notify` dell'intero server, come sono le scansioni programmate; non dopo le scansioni con `--root`, `--exclude` o `--max-depth`. Imposta il periodo del monitor poco sopra l'intervallo tra due scansioni (con scansioni alle 05:00 e alle 14:00, 16 ore).
- **Up o down.** Problemi trovati sui siti e controlli che non hanno potuto girare sono una scansione che ha fatto il suo lavoro: up. Una scansione fallita, notifiche o eventi non inviati sono down. Un errore va a `fail_url`; senza, a `url` se contiene `{status}`; altrimenti non viene inviato nulla e il monitor nota l'heartbeat mancante.
- **Segnaposto** in entrambi gli URL: `{status}` (`up` o `down`), `{message}` (per esempio "12 site(s), 3 finding(s)", oppure l'errore) e `{duration_ms}` (durata della scansione).
- **Provarlo.** `sudo wpatrol notify test` invia anche un heartbeat; `wpatrol config check` mostra dove viene inviato.
- L'URL permette a chiunque di inviare segnalazioni al posto di questo server: tieni la configurazione leggibile solo da root. Non compare mai negli errori.

| Monitor | `url` | `fail_url` |
|---|---|---|
| Uptime Kuma (monitor Push) | `https://<kuma>/api/push/<token>?status={status}&msg={message}&ping={duration_ms}` | non serve |
| healthchecks.io | `https://hc-ping.com/<uuid>` | `https://hc-ping.com/<uuid>/fail` |
| Better Stack | l'URL di heartbeat che mostra (`…/api/v1/heartbeat/<token>`) | lo stesso URL seguito da `/fail` |
| Cronitor | `https://cronitor.link/p/<chiave>/<monitor>?state=complete` | `https://cronitor.link/p/<chiave>/<monitor>?state=fail` |

Gli altri servizi funzionano allo stesso modo: copia l'URL che danno per l'heartbeat.

## Come vengono trovate le installazioni

Una cartella è considerata un core WordPress se contiene sia `wp-includes/version.php` sia `wp-settings.php`. Dal core, wpatrol ricava il layout guardando i file intorno:

| Layout | Come viene riconosciuto |
|---|---|
| `classic` | `wp-content` dentro la cartella del core; `wp-config.php` lì o una cartella sopra |
| `bedrock` | Core in una sottocartella (`web/wp`), contenuti accanto (`web/app`), `config/application.php` nel progetto |
| `radicle` | Come Bedrock, ma con web root `public/` e `roots/acorn` in `composer.json` (oppure `bedrock/application.php`) |
| `composer` | Qualsiasi altro layout con core e contenuti in cartelle separate |

Viene riconosciuta anche la convenzione di RunCloud (`/home/<utente>/webapps/<app>`): il nome dell'app diventa il nome del sito.

Per velocità e sicurezza la ricerca non entra in `node_modules`, `vendor`, `.git`, nelle cartelle dei contenuti (`plugins` + `themes`, quindi anche `uploads`) e non segue i link simbolici. La profondità massima predefinita è 8 livelli sotto ogni radice (`--max-depth`).

## Sviluppo

### Requisiti

Go (la versione minima è in `go.mod`). Su macOS: `brew install go`. Le release vengono compilate e pubblicate da GitHub Actions.

### Comandi principali

```zsh
make build        # compila ./bin/wpatrol per il sistema in uso
make test         # esegue i test
make lint         # controlla formattazione (gofmt) e go vet
make build-linux  # compila i binari Linux (amd64 e arm64) in ./bin

# Prova la discovery su una cartella locale
./bin/wpatrol sites --root ~/Sites
```

Le funzioni che leggono dati non fidati (file di configurazione, `.env`, PHP serializzato, intestazioni dei plugin, feed delle vulnerabilità, firme) hanno test di fuzzing. `go test` esegue i loro input di partenza; un workflow settimanale fa il fuzzing di ciascuna per cinque minuti. Per farlo in locale su una:

```zsh
go test ./internal/wpdb -run '^$' -fuzz '^FuzzReadPHPConfig$' -fuzztime 1m
```

### Provare su installazioni WordPress vere

```zsh
dev/fixtures.sh                      # scarica WordPress e prepara i siti di prova in dev/sites
./bin/wpatrol scan --root dev/sites
```

Lo script crea un'installazione per ogni layout (classico, classico in italiano, RunCloud, Bedrock, Radicle) e una **compromessa apposta**, con un core modificato, file PHP estranei e una web shell in `uploads`. Il "malware" è testo innocuo. Servono solo `curl` e `tar`: non c'è bisogno di web server o database, perché wpatrol legge solo i file.

### Release

Le release sono compilate, firmate e pubblicate da GitHub Actions quando un manutentore crea un tag `v*` su `main`:

```zsh
git checkout main && git pull
git tag v1.2.3
git push origin v1.2.3
```

Il workflow `Release` esegue i test, compila i binari Linux amd64 e arm64, firma `checksums.txt` con minisign e pubblica la release con l'installer. Il job di rilascio usa l'environment `release`: la chiave di firma è un suo segreto, e il job parte solo dopo l'approvazione di un manutentore. La chiave pubblica (ID `0C0C2DF3C73B7A97`) è incorporata nel binario (`internal/update/update.go`) e nell'installer.

Chi compila e firma le proprie release può indicare un'altra chiave e un altro repository al momento della compilazione (`-ldflags "-X github.com/encodia/wpatrol/internal/update.PublicKey=... -X github.com/encodia/wpatrol/internal/update.Repository=..."`). Per provare in locale senza pubblicare:

```zsh
MINISIGN_KEY_FILE=~/.minisign/wpatrol.key MINISIGN_PASSWORD=... goreleaser release --snapshot --clean
```

### Struttura del progetto

```
cmd/wpatrol/         punto di ingresso del programma (main)
internal/cli/        comandi e opzioni della riga di comando
internal/discovery/  ricerca delle installazioni e riconoscimento del layout
internal/checks/     controlli di sicurezza eseguiti su ogni sito (signatures.go: firme dei malware)
internal/yara/       regole YARA in Go puro: lettura e ricerca
internal/wpdb/       credenziali del database dalla configurazione e connessione in sola lettura
internal/admins/     amministratori di un sito, confronto con il riferimento approvato
internal/dbscan/     codice iniettato nel database, indirizzi del sito, plugin attivi, cron
internal/dbhealth/   misure del database e loro storia
internal/outdated/   stato delle release su wordpress.org, versioni di PHP dei siti
internal/vulns/      feed delle vulnerabilità, inventario di core, plugin e temi
internal/integrity/  checksum ufficiali di plugin e temi, riferimenti per quelli premium e custom
internal/phpver/     confronto delle versioni come version_compare di PHP
internal/findings/   problemi trovati (gravità, file, messaggio) e controlli non eseguiti
internal/config/     lettura e validazione del file di configurazione
internal/notify/     notifiche Discord, Slack, Telegram ed email, memoria dei problemi già inviati
internal/events/     eventi JSON per i SIEM
internal/reports/    risultati completi delle ultime scansioni, per wpatrol report
internal/schedule/   systemd timer e cron per la scansione giornaliera
internal/update/     self-update con verifica della firma minisign
tools/sign/          firma delle release (usato da GoReleaser, non fa parte del binario)
install.sh           installer pubblicato con ogni release
contrib/wazuh/       regole di esempio per Wazuh
dev/                 strumenti per lo sviluppo (siti di prova)
internal/version/    versione, commit e data di build
```

In Go le cartelle sotto `internal/` sono pacchetti utilizzabili solo da questo progetto. I test stanno accanto al codice, nei file `*_test.go`, e creano al volo strutture di cartelle finte per ogni layout.

### Due cose utili da sapere su Go, venendo da PHP

- `go build` produce un unico eseguibile senza dipendenze. Con `GOOS` e `GOARCH` si compila per altri sistemi: dal Mac si ottiene il binario Linux senza bisogno di una macchina Linux.
- Le dipendenze sono in `go.mod` e `go.sum`, l'equivalente di `composer.json` e `composer.lock`. Si scaricano da sole alla prima compilazione.

## Contribuire

Segnalazioni e proposte sono benvenute come issue; per ora le pull request non vengono accettate. Vedi [CONTRIBUTING.md](CONTRIBUTING.md). Le vulnerabilità di wpatrol si segnalano in privato: vedi [SECURITY.md](SECURITY.md).

## Privacy

wpatrol gira sui tuoi server e non invia a nessuno dati sui siti, tranne a te. Le sole connessioni in uscita sono:
- **api.wordpress.org** e **downloads.wordpress.org**: checksum del core, di plugin e temi, informazioni sulle release. Le richieste contengono solo versioni e nomi pubblici (slug) di core, plugin e temi;
- **Wordfence Intelligence**, se configuri la chiave: wpatrol scarica l'intero feed e fa il confronto sul server, senza inviare nulla sui siti;
- **GitHub**: controllo e download delle nuove versioni;
- i **canali di notifica** che configuri (Discord, Slack, Telegram, il tuo server SMTP, Amazon SES), che ricevono i problemi trovati;
- i **siti stessi**, solo con i controlli HTTP opzionali;
- il **monitor dell'heartbeat**, se ne configuri uno: riceve l'esito della scansione, il numero di siti e di problemi e la durata, oppure l'errore.

Lo stato (problemi notificati, riferimenti approvati con login ed email degli amministratori, cache) resta nella cartella di stato del server, leggibile solo da root.

## Licenza e note legali

wpatrol è distribuito con licenza [Apache 2.0](LICENSE). Copyright 2026 Encodia.

wpatrol è fornito "così com'è", senza garanzie (vedi la licenza). Aiuta a trovare problemi, ma non garantisce che un sito sia sicuro né che un sito senza segnalazioni non sia compromesso, e non sostituisce backup, aggiornamenti e una verifica umana.

WordPress è un marchio registrato della WordPress Foundation. wpatrol non è affiliato, approvato né sponsorizzato dalla WordPress Foundation, da Automattic o da WordPress.org. Gli altri nomi di prodotti citati appartengono ai rispettivi titolari e sono usati solo per descrivere la compatibilità.
