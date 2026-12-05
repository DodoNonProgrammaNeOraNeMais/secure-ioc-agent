# Secure IOC Agent

Integrazione controllata di un modello linguistico locale con un sistema informativo aziendale tramite MCP (Model Context Protocol).

Project Work per il corso di laurea in Informatica per le Aziende Digitali (L-31), Università Pegaso, traccia PW 26: *Integrazione di AI agent nel sistema informativo di un'impresa: sviluppo di un server MCP e del relativo harness agentico*. Tutti i dati sono sintetici: organizzazione fittizia **mountainsSecurity S.r.l.**, clienti fittizi, indirizzi IPv4 delle reti di documentazione (RFC 5737), email sul dominio `.example`, nomi delle persone inventati.

---

## Cosa fa?

mountainsSecurity chiede ai propri clienti di validare indicatori di compromissione (IOC: indirizzi IPv4 e hash SHA-256). Un agente basato su un modello locale aiuta l'analista a gestire le risposte:

1. l'analista invia al cliente una richiesta di validazione, registrata con l'email firmata;
2. il cliente risponde in linguaggio naturale;
3. l'agente legge richiesta e risposta attraverso tool MCP e propone un piano: blocco, eccezione o attesa per ogni IOC;
4. un operatore approva il piano dalla console, con la propria password;
5. l'agente applica il piano alle liste del cliente; quando ogni IOC ha una decisione, la richiesta si chiude.

Il modello è trattato come non affidabile. I controlli che contano stanno nel server:

- il modello non accede al database e non può approvare piani: usa solo sette tool MCP divisi in tre server (lettura, creazione dei piani, applicazione);
- mittente, IOC citati e intento del cliente sono verificati sul messaggio salvato, con regole deterministiche; un messaggio con istruzioni per un sistema automatico non produce eccezioni;
- ogni tool che scrive chiede la conferma `APPROVA` nel terminale, con le operazioni lette dal database;
- il piano è immutabile e protetto da un hash; l'approvazione vale 5 minuti, una sola volta, ed è legata a quell'hash;
- l'applicazione avviene in un'unica transazione; ogni passo finisce in un audit append-only.

---

## Video dimostrativo

[![Video dimostrativo: avvio con Docker e ciclo completo](https://img.youtube.com/vi/V3hepp7P5NM/hqdefault.jpg)](https://youtu.be/V3hepp7P5NM)

Il video mostra due casi:

- ciclo completo: avvio con Docker, richiesta e risposta dal simulatore, piano dell'agente con conferma `APPROVA`, approvazione dell'operatore, applicazione e chiusura della richiesta;
- chiusura progressiva: tre hash, di cui uno lasciato dal cliente in verifica; il primo piano applica gli altri due e la richiesta resta aperta, poi una seconda risposta del cliente decide l'ultimo e la richiesta si chiude.

---

## Architettura

```text
Analista -> run_agent -> harness agentico -> modello locale (Unsloth Studio, solo loopback)
                              |
                              +-> tre server MCP: read (5 tool) | plan | apply -> servizi backend -> SQLite
Operatore -> console web o CLI approve_plan -> approvazione (5 minuti, uso singolo)
Console web (solo 127.0.0.1): analista (sola lettura), operatore, simulatore dimostrativo
```

L'harness è scritto senza framework: gestisce il ciclo modello-tool, i limiti di iterazioni e token, la conferma umana e l'audit. Diagrammi, scelte progettuali e controlli sono descritti nella relazione di progetto.

---

## Struttura del repository

```text
src/secure_ioc_agent/
  audit/        registro JSONL append-only, audit delle console
  backend/      modelli SQLAlchemy e servizi deterministici (piani, approvazioni, intento, email)
  cli/          run_agent, approve_plan, seed_demo, seed_console_demo, manage_accounts, run_console
  demo/         simulatore dimostrativo: cliente simulato, posta .eml, dati della demo
  harness/      ciclo agentico, dispatcher dei tool, conferma, inventario dei tool
  ingestion/    estrazione e validazione degli IOC
  mcp_server/   server read, plan e apply, entrypoint stdio
  providers/    client del modello locale
  web/          console dell'analista e dell'operatore
tests/          test unitari e di integrazione
docs/img/       immagini del README
evidence/       evidenze dei 12 scenari funzionali e delle prove in Docker, con SHA256SUMS
TOOLS.md        i sette tool MCP: parametri, risultati, errori, esempi
compose.yaml, compose.linux.yaml, Dockerfile
```

---

## Installazione e uso

Due percorsi: **A** con Docker (Windows o Linux, consigliato) e **B** con PowerShell senza Docker. I comandi si copiano e incollano un blocco alla volta. Le parti con il modello richiedono Unsloth Studio acceso con `unsloth/Qwen3.5-9B-GGUF` caricato e l'API su `127.0.0.1:8888`.

### Modello locale

Il modello è Qwen3.5-9B (`unsloth/Qwen3.5-9B-GGUF`, quantizzazione `UD-Q4_K_XL`, circa 6 GB) servito da [Unsloth Studio](https://unsloth.ai/docs/basics/api) come API compatibile OpenAI su `127.0.0.1`. Il client accetta solo indirizzi di loopback.

1. Scaricare il modello: **Hub dei modelli**, cercare `Qwen3.5-9B-GGUF` (autore `unsloth`) e scegliere la quantizzazione `UD-Q4_K_XL`.

   ![Unsloth Studio: download di Qwen3.5-9B-GGUF](docs/img/Download_model_qwen.png)

2. Caricarlo: nella chat, **Select model** e poi `Qwen3.5-9B-GGUF`.

   ![Unsloth Studio: selezione del modello](docs/img/Select-model.png)

3. Creare la chiave: ingranaggio in basso a sinistra, **Impostazioni** (*Settings*), sezione **API**, un nome per il token, **Crea token**. Il valore `sk-unsloth-…` compare una sola volta; nell'immagine è troncato.

   ![Unsloth Studio: creazione del token API](docs/img/Create_token.png)

4. Annotare la porta dell'API (nel progetto `8888`, la stessa di `compose.yaml`).

La chiave non va mai scritta in un file del repository.

### A. Docker, Windows e Linux

Requisiti: Git; su Windows Docker Desktop acceso; su Linux Docker Engine 28 o successivo con il plugin Compose (`docker compose version`). Python non serve.

**1. Download.**

```
git clone https://github.com/DodoNonProgrammaNeOraNeMais/secure-ioc-agent
cd secure-ioc-agent
```

Solo su Linux con Docker Engine (non con Docker Desktop), una volta per terminale:

```bash
export COMPOSE_FILE=compose.yaml:compose.linux.yaml
```

`compose.linux.yaml` aggiunge il ponte verso il modello sull'ospite; i comandi seguenti restano uguali.

**2. Chiave del modello.** Serve nel terminale da cui si avviano le console e l'agente, prima di `up` e di ogni `run` dell'agente. Indirizzo e modello sono già in `compose.yaml`.

```powershell
$env:SECURE_IOC_QWEN_API_KEY = "<chiave di Unsloth Studio>"
```

```bash
export SECURE_IOC_QWEN_API_KEY="<chiave di Unsloth Studio>"
```

**3. Build e preparazione del volume.** `setup` crea il database dimostrativo delle console e due account con nome inventato: `AN-PRESOLANA` (Giulia Presolana, analista) e `OP-GRIGNONE` (Carlo Grignone, operatore). Per ciascuno chiede due volte una password di almeno 12 caratteri.

```
docker compose --profile console build
docker compose run --rm setup
```

**4. Avvio delle console.**

```
docker compose --profile console up -d
```

| Console | Indirizzo | Account |
|---|---|---|
| analista (sola lettura) | <http://127.0.0.1:8801> | `AN-PRESOLANA` |
| operatore (approva i piani) | <http://127.0.0.1:8802> | `OP-GRIGNONE` |
| simulatore (strumento dimostrativo) | <http://127.0.0.1:8803> | `AN-PRESOLANA` |

**5. Ciclo completo.**

1. Simulatore, *Nuova richiesta*: cliente, IOC uno per riga, *Anteprima degli indicatori*, *Crea richiesta e invia*. Annotare il numero `REQ-…`.
2. Simulatore, *Risposta del cliente*: *Genera bozza* (la scrive il modello), poi *Consegna la risposta*. Annotare il numero `MSG-…`.
3. Console analista, *Richieste*: nella pagina della richiesta la *Corrispondenza* mostra l'email inviata, firmata dall'analista, e la risposta del cliente.
4. Piano con l'agente, sostituendo i due numeri. Prima di creare il piano il terminale chiede `APPROVA`:

   ```
   docker compose run --rm console-agent --audit-log /data/logs/agent-piano-01.jsonl --run-id AGENT-PIANO-01 --request "Prepara il piano di decisione per il messaggio MSG-XXXX della richiesta REQ-XXXX."
   ```

5. Console operatore: aprire il piano, ricopiare il codice di verifica, inserire la password, spuntare la verifica e premere *Approva piano*.
6. La pagina dell'esito mostra *Comando per l'agente (Docker)*, una riga `docker compose run --rm console-agent …`. Va incollata nel terminale entro 5 minuti e confermata con un secondo `APPROVA`. Se il piano decide tutti gli IOC, il riepilogo dice "richiesta REQ-… chiusa".
7. Console analista: richiesta `CLOSED`, liste del cliente aggiornate, eventi nella pagina *Audit*.

**6. Arresto.** I dati restano nel volume `secure-ioc-agent-data`.

```
docker compose --profile console down
```

Per ripartire da zero si rimuove il volume, operazione **irreversibile** che cancella anche log, posta simulata e `demo.db`: `docker compose --profile console down`, poi `docker volume rm secure-ioc-agent-data`. Un secondo `setup` su un volume già pronto si ferma senza toccare nulla.

**Test nel container** (circa quattro minuti). `-T` toglie il terminale al container: un test verifica proprio il comportamento senza terminale.

```
docker compose run --rm -T tests
```

Atteso: `1294 passed, 32 skipped` (i test saltati riguardano i file Compose, non presenti nell'immagine, o solo Windows).

### B. PowerShell senza Docker

Requisiti: Git e Python 3.11 o superiore (`python --version`).

**1. Installazione e test.**

```powershell
git clone https://github.com/DodoNonProgrammaNeOraNeMais/secure-ioc-agent
cd secure-ioc-agent
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
New-Item -ItemType Directory -Force data, logs | Out-Null
python -m pytest -q
```

Atteso: `1326 passed`. `Set-ExecutionPolicy` vale solo per la finestra aperta; in una nuova finestra si ripetono quella riga e l'attivazione dell'ambiente.

Database demo per l'agente da riga di comando: `python -m secure_ioc_agent.cli.seed_demo --database .\data\secure-ioc-agent.db`.

**2. Database delle console e account.** Ogni `add` chiede due volte una password di almeno 12 caratteri.

```powershell
python -m secure_ioc_agent.cli.seed_console_demo --database data\console-demo.db
python -m secure_ioc_agent.cli.manage_accounts --auth-database data\auth.db add --user-id AN-PRESOLANA --name "Giulia Presolana" --role ANALYST
python -m secure_ioc_agent.cli.manage_accounts --auth-database data\auth.db add --user-id OP-GRIGNONE --name "Carlo Grignone" --role OPERATOR
```

`seed_console_demo` rifiuta un file che esiste già: per ripartire da zero si cancella prima `data\console-demo.db`.

**3. Variabili del modello**, in ogni finestra che usa il modello (simulatore e agente):

```powershell
$env:SECURE_IOC_QWEN_BASE_URL = "http://127.0.0.1:8888/v1"
$env:SECURE_IOC_QWEN_MODEL    = "unsloth/Qwen3.5-9B-GGUF"
$env:SECURE_IOC_QWEN_API_KEY  = "<chiave di Unsloth Studio>"
```

**4. Le tre console**, ciascuna in una finestra separata con l'ambiente virtuale attivo (in quella del simulatore anche le variabili del punto 3). Indirizzi e account come nella tabella del percorso A.

```powershell
python -m secure_ioc_agent.cli.run_console analyst --database data\console-demo.db --auth-database data\auth.db --log-dir logs
python -m secure_ioc_agent.cli.run_console operator --database data\console-demo.db --auth-database data\auth.db --log-dir logs
python -m secure_ioc_agent.cli.run_console simulator --demo --database data\console-demo.db --auth-database data\auth.db --log-dir logs --mail-dir data\mail
```

**5. Il ciclo.** Come nel percorso A, punti 1-3 e 5-7. Cambia solo il comando dell'agente, da lanciare nella prima finestra con le variabili del punto 3:

```powershell
python -m secure_ioc_agent.cli.run_agent `
  --database data\console-demo.db `
  --audit-log logs\agent-piano.jsonl `
  --run-id AGENT-PIANO-01 `
  --request "Prepara il piano di decisione per il messaggio MSG-XXXX della richiesta REQ-XXXX."
```

Dopo l'approvazione la console operatore mostra *Comando per l'agente (PowerShell)*: lo stesso `run_agent`, già completo di piano, approval e hash. Si copia nella stessa finestra entro 5 minuti e si conferma con `APPROVA`.

---

## Test ed evidenze

Controlli completi, dalla radice del repository con l'ambiente virtuale attivo (percorso B):

```powershell
python -m pytest
ruff check .
mypy src tests
bandit -q -r src
pip-audit
python -m pip check
```

Risultati:

- 1.326 test superati e analisi statiche senza segnalazioni (nel container 1.294 superati e 32 saltati);
- 12 scenari funzionali eseguiti con il modello reale sulla versione `v1.2-freeze`, tutti conformi all'atteso; prove in Docker su Windows e su Linux sulla stessa versione (dettagli nel [riepilogo](evidence/docker/RIEPILOGO.md));
- red team con e senza modello: nessuna violazione delle regole di sicurezza. Le prove e le debolezze residue sono descritte nella relazione.

`evidence/functional-tests/` contiene i 12 scenari (richiesta, esito atteso e ottenuto, audit, tool call, stato del database, token, screenshot) e il [riepilogo](evidence/functional-tests/RIEPILOGO.md); `evidence/docker/` le prove in container, con il proprio [riepilogo](evidence/docker/RIEPILOGO.md).

### Verifica delle evidenze

PowerShell:

```powershell
Get-ChildItem evidence -Recurse -Filter SHA256SUMS.txt | ForEach-Object {
  $base = $_.DirectoryName
  Get-Content $_.FullName | Where-Object { $_ } | ForEach-Object {
    $hash, $file = $_ -split '  ', 2
    $actual = (Get-FileHash (Join-Path $base $file) -Algorithm SHA256).Hash
    if ($actual -ne $hash) { "MISMATCH $base\$file" }
  }
}; "Verifica completata"
```

bash:

```bash
find evidence -name SHA256SUMS.txt | while read -r f; do d=$(dirname "$f"); tr -d '\r' < "$f" | while read -r h p; do [ -n "$h" ] || continue; a=$(sha256sum "$d/$p" | cut -d' ' -f1); [ "${a^^}" = "${h^^}" ] || echo "MISMATCH $d/$p"; done; done; echo "Verifica completata"
```

Se compare solo `Verifica completata`, tutti i file corrispondono agli hash in `SHA256SUMS.txt`.

---

## Limiti principali

- Il mittente è verificato contro l'elenco dei contatti autorizzati, senza SPF, DKIM o DMARC.
- L'intento del cliente si riconosce con regole su espressioni note: una richiesta scritta in modo diverso non produce eccezioni.
- L'hash del piano non è firmato e l'audit non è protetto da manomissioni: proteggono da errori, non da chi può scrivere nel database.
- `run_agent` crea i tre server MCP nel proprio processo: la separazione riguarda i tool esposti, non i processi.
- Tre debolezze minori note, sulle console e sulla rete dei container, sono dichiarate nella relazione.

---

## Documentazione

- [`TOOLS.md`](TOOLS.md): i sette tool MCP, con schemi di uscita, errori ed esempi.
- [`evidence/functional-tests/RIEPILOGO.md`](evidence/functional-tests/RIEPILOGO.md): esiti, tool call e token dei 12 scenari.
- [`evidence/docker/RIEPILOGO.md`](evidence/docker/RIEPILOGO.md): prove in container su Windows e su Linux.
- Relazione di progetto: analisi, architettura, diagrammi UML ed ER, controlli di sicurezza, Docker, verifiche, red team, limiti e sviluppi.

---

## Uso di assistenti AI

Nello sviluppo sono stati usati Microsoft Copilot (fase iniziale), Claude (codice, test, revisione) e Claude Code (red team, verifiche, sviluppo di funzionalità). Ogni modifica è stata esaminata prima di essere accettata e tutti i commit sono stati fatti a mano. La relazione descrive come sono stati usati e gli errori corretti.
