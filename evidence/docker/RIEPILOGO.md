# Evidenze Docker

Versione: commit `c52ca1829dc2` (Regenerate the twelve functional scenarios on the Docker version).
Raccolta: 2026-11-23, con `..\secure-ioc-prove\docker-03\raccogli.py`.

Lo stack è stato eseguito come progetto Compose a sé, con un volume dedicato (file di override
che cambia solo il nome del volume). Servizi, porte, opzioni di sicurezza e comandi sono quelli di
`compose.yaml`. I percorsi locali, i nomi dell'utente e del computer, gli indirizzi privati e gli
identificativi dei container sono sostituiti da segnaposto tra parentesi angolari.

## Windows (Docker Desktop)

| File | Contenuto | Esito |
|---|---|---|
| `windows/00-ambiente.txt` | commit, versioni di Docker, build dell'immagine | OK |
| `windows/01-test-container.txt` | suite di test nel container (1327 passed, 32 skipped in 283.64s (0:04:43)) | OK |
| `windows/02-setup.txt` | setup senza terminale rifiutato, setup interattivo, account con nome | OK nella sostanza, un controllo sulla trascrizione NO (vedi nota) |
| `windows/03-avvio.txt` | avvio di gateway e tre console, log senza errori | OK |
| `windows/04-porte.txt` | porte 8801-8803 solo su 127.0.0.1 | OK |
| `windows/05-http.txt` | 61 controlli HTTP: intestazioni, cookie, CSRF, Host, Origin, collegamenti | OK |
| `windows/06-isolamento.txt` | utente, capacità, NoNewPrivs, sola lettura; mcp-read senza rete | OK |
| `windows/07-ciclo/stato-database.txt` | ciclo completo: richiesta, risposta, piano, approvazione in console, applicazione, richiesta chiusa | OK nella sostanza, un controllo sulla trascrizione NO (vedi nota) |
| `windows/08-persistenza.txt` | dati identici dopo down e up, riavvio del gateway | OK |
| `windows/09-arresto.txt` | nessun container residuo | OK |

**Nota sui due controlli NO.** Entrambi cercano una frase nella trascrizione del terminale
(`Start-Transcript` di Windows PowerShell 5.1), che non registra l'output dei programmi eseguiti
dentro il container né il canale degli errori. Mancano quindi il messaggio di rifiuto del secondo
`setup` e la riga "richiesta REQ-0007 chiusa" stampata dall'agente, che sono visibili negli
screenshot `02-setup-terminale.png` e `07-06-agente-applicazione.png`. Tutti gli altri controlli
degli stessi file sono OK: in `02-setup.txt` il rifiuto senza terminale, il volume e i due account
con nome; in `07-ciclo/stato-database.txt`, letti dal database e dagli audit, il piano `APPLIED`,
l'approvazione `USED`, la richiesta `CLOSED`, `request_closed` vero nell'audit dell'agente,
l'approvazione registrata dalla console operatore, l'email firmata, la risposta del cliente e
l'esecuzione della riga Docker mostrata dalla console.

Screenshot in `windows/screenshots/`: `02-setup-terminale.png`, `04-analista.png`, `04-operatore.png`, `07-01-simulatore-richiesta.png`, `07-02-simulatore-risposta.png`, `07-03-analista-corrispondenza.png`, `07-04-agente-piano.png`, `07-06-agente-applicazione.png`, `07-07-analista-richiesta-chiusa.png`.

## Linux (Docker Engine su Ubuntu 24.04 in WSL)

Esiti della prova del 22/11/2026 con `compose.yaml` e `compose.linux.yaml` e un finto modello su
`127.0.0.1:8888`, eseguita sulla versione di quel giorno (fase DOCKER 02) e non ripetuta sul commit
indicato sopra. Copiati da `docker-02\output-linux` senza modifiche di contenuto, salvo la
sostituzione dei dati locali. Il file della build non è incluso: contiene solo "Built".

| File | Contenuto |
|---|---|
| `linux/00_docker.txt` | versioni di Docker Engine, Compose e Ubuntu |
| `linux/02_setup_senza_terminale.txt` | setup senza terminale: rifiuto, nessuna modifica |
| `linux/02_setup.txt` | setup interattivo: database e due account con nome (password non visibili) |
| `linux/02_setup_secondo.txt` | setup ripetuto: rifiuto, volume invariato |
| `linux/02_account.txt` | elenco degli account |
| `linux/03_up.txt` | avvio con compose.yaml e compose.linux.yaml |
| `linux/03_ps.txt` | container in esecuzione, porte solo su 127.0.0.1 |
| `linux/03_logs.txt` | log senza errori; il gateway inoltra al socket UNIX |
| `linux/04_porte.txt` | porte in ascolto, nessun socat TCP sull'ospite, socket 0600 su tmpfs, nessuna connessione dall'indirizzo WSL |
| `linux/05-07_http.txt` | 61 controlli HTTP |
| `linux/08_modello.txt` | simulatore e finto modello attraverso il ponte |
| `linux/08_senza_file_linux.txt` | controllo a contrario con richiesta HTTP: senza compose.linux.yaml il modello non si raggiunge |
| `linux/12_dopo_riavvio.txt` | persistenza dopo down e up, 61/61, riavvio del gateway |
| `linux/13_isolamento.txt` | utenti, capacità, NoNewPrivs, radice in sola lettura (console, gateway, model-relay) |
| `linux/14_arresto.txt` | nessun container residuo |

**Correzione sul controllo a contrario del punto 8.** La prima versione delle istruzioni Linux
provava a raggiungere il modello con `socket.create_connection` verso `127.0.0.1:8888`: dentro il
container quella porta è sempre del gateway, che accetta la connessione anche quando non può
inoltrarla, quindi la prova risultava sempre riuscita e non dimostrava nulla. Vale il controllo
fatto dopo, salvato in `linux/08_senza_file_linux.txt`: una richiesta HTTP vera a
`/v1/models`, che senza `compose.linux.yaml` fallisce (`RemoteDisconnected`: il gateway chiude
la connessione) e con il file riceve una risposta del finto modello (`status 501`).

## Verifica

`SHA256SUMS.txt` elenca tutti i file della cartella, questo compreso, con percorsi relativi.
Si verifica con il comando del README o con `verify_evidence.py --evidence-dir`.
