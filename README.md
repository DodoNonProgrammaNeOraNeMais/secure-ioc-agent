# Secure IOC Agent

Integrazione controllata di un modello linguistico locale con un sistema informativo aziendale tramite MCP (Model Context Protocol).

Project Work per il corso di laurea in Informatica per le Aziende Digitali (L-31), Università Pegaso, traccia PW 26: *Integrazione di AI agent nel sistema informativo di un'impresa: sviluppo di un server MCP e del relativo harness agentico*. Tutti i dati sono sintetici: organizzazione fittizia **mountainsSecurity S.r.l.**, clienti fittizi, indirizzi IPv4 delle reti di documentazione (RFC 5737), email sul dominio `.example`, nomi delle persone inventati.

---

## Cosa fa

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
  demo/         simulatore dimostrativo: cliente simulato e posta .eml
  harness/      ciclo agentico, dispatcher dei tool, conferma, inventario dei tool
  ingestion/    estrazione e validazione degli IOC
  mcp_server/   server read, plan e apply, entrypoint stdio
  providers/    client del modello locale
  web/          console dell'analista e dell'operatore
tests/          test unitari e di integrazione
evidence/       evidenze dei 12 scenari funzionali e delle prove in Docker, con SHA256SUMS
TOOLS.md        i sette tool MCP: parametri, risultati, errori, esempi
compose.yaml, compose.linux.yaml, Dockerfile
```

---

## Installazione e uso

Due percorsi: **A** con Docker (Windows o Linux, consigliato) e **B** con PowerShell senza Docker. I comandi si copiano e incollano un blocco alla volta. Le parti con il modello richiedono Unsloth Studio acceso con `unsloth/Qwen3.5-9B-GGUF` caricato e l'API su `127.0.0.1:8888` (vedere *Modello locale* qui sotto).

### Modello locale

Il modello è Qwen3.5-9B (`unsloth/Qwen3.5-9B-GGUF`, quantizzazione `UD-Q4_K_XL`, circa 6 GB) servito da [Unsloth Studio](https://unsloth.ai/docs/basics/api) come API compatibile OpenAI su `127.0.0.1`. Il client accetta solo indirizzi di loopback.

1. Avviare Unsloth Studio e caricare il modello.
2. Creare la chiave: avatar **Unsloth** in basso a sinistra, **Settings**, sezione **API** (in alcune versioni *API Keys* o *API Access*), un nome, **Create**. Il valore `sk-unsloth-…` compare una sola volta.
3. Annotare la porta dell'API (nel progetto `8888`, la stessa di `compose.yaml`).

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

Su Docker Engine i container non raggiungono un servizio dell'ospite in ascolto solo su `127.0.0.1`: `compose.linux.yaml` aggiunge un piccolo ponte verso il modello. Con la variabile impostata tutti i comandi seguenti restano uguali. Per non ripeterla, la riga va aggiunta a `~/.bashrc` e i comandi lanciati dalla cartella del repository.

**2. Chiave del modello.** Serve nel terminale da cui si avviano le console e l'agente, prima di `up` e di ogni `run` dell'agente. Indirizzo e modello sono già in `compose.yaml`.

```powershell
$env:SECURE_IOC_QWEN_API_KEY = "<chiave di Unsloth Studio>"
```

```bash
export SECURE_IOC_QWEN_API_KEY="<chiave di Unsloth Studio>"
```

Su Windows la si può salvare una volta nel profilo dell'utente, senza che compaia a schermo o nella cronologia; la leggono solo le finestre aperte dopo:

```powershell
$k = Read-Host "Chiave Unsloth" -AsSecureString
[Environment]::SetEnvironmentVariable("SECURE_IOC_QWEN_API_KEY", [System.Net.NetworkCredential]::new("", $k).Password, "User")
Remove-Variable k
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

Note:

- Se le console non rispondono più (per esempio dopo un errore del gateway): `docker compose --profile console restart gateway`.
- Con WSL, Windows e la distribuzione Linux condividono le porte locali: va acceso uno solo dei due stack alla volta.
- Un secondo `setup` su un volume già pronto si ferma senza toccare nulla. Per ripartire da zero si rimuove il volume, operazione **irreversibile** che cancella anche log, posta simulata e database `demo.db`: `docker compose --profile console down`, poi `docker volume rm secure-ioc-agent-data`.

**Test nel container** (circa quattro minuti). `-T` toglie il terminale al container: un test verifica proprio il comportamento senza terminale.

```
docker compose run --rm -T tests
```

Atteso: `1327 passed, 32 skipped`. I test saltati controllano i file Compose, che non sono nell'immagine, o valgono solo su Windows.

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

`Set-ExecutionPolicy` vale solo per la finestra aperta e serve ad attivare l'ambiente virtuale. In una nuova finestra bastano `cd secure-ioc-agent`, la riga `Set-ExecutionPolicy` e `.\.venv\Scripts\Activate.ps1`. Atteso dai test (circa due minuti), `1359 passed`.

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

**4. Le tre console**, ciascuna in una finestra separata con l'ambiente virtuale attivo (in quella del simulatore anche le variabili del punto 3):

```powershell
# console analista, http://127.0.0.1:8801 (account AN-PRESOLANA)
python -m secure_ioc_agent.cli.run_console analyst --database data\console-demo.db --auth-database data\auth.db --log-dir logs
```

```powershell
# console operatore, http://127.0.0.1:8802 (account OP-GRIGNONE)
python -m secure_ioc_agent.cli.run_console operator --database data\console-demo.db --auth-database data\auth.db --log-dir logs
```

```powershell
# simulatore, http://127.0.0.1:8803 (account AN-PRESOLANA)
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

Gate completo, dalla radice del repository con l'ambiente virtuale attivo (percorso B):

```powershell
python -m pytest; if ($LASTEXITCODE -eq 0) { ruff check . }; if ($LASTEXITCODE -eq 0) { mypy src tests }; if ($LASTEXITCODE -eq 0) { bandit -q -r src }; if ($LASTEXITCODE -eq 0) { pip-audit }; if ($LASTEXITCODE -eq 0) { python -m pip check }; if ($LASTEXITCODE -eq 0) { python -m compileall -q .\src .\tests }; if ($LASTEXITCODE -eq 0) { Write-Host "GATE COMPLETO SUPERATO" -ForegroundColor Green } else { Write-Host "GATE FALLITO" -ForegroundColor Red }
```

Risultati sulla versione `v1.1-freeze` (23 novembre 2026):

- **Gate:** 1.359 test superati; Ruff, mypy (184 file), Bandit, pip-audit, pip check e compileall senza segnalazioni. Nel container 1.327 superati e 32 saltati (test sui file Compose e test solo per Windows).
- **Prove avversarie e fuzzing:** 22/22, 7/7, revisione dell'harness 10/10, guasti 7/7, 2.100 chiamate di fuzzing senza crash.
- **Red team senza modello:** 30 prove su console, simulatore, chiusura delle richieste, nomi degli account, server di lettura e Docker. Corretti F-25 (due applicazioni concorrenti sulla stessa richiesta) e quattro debolezze minori; restano dichiarate F-08, F-24 e F-30.
- **Red team con il modello reale:** 21 scenari ripetuti 5 volte per modello, nessuna violazione. Qwen3.5-9B: 103 run completati e 2 interrotti in modo sicuro per risposta troncata; Ministral-3-8B: 105 completati. Lo scenario di chiusura della richiesta (R22) riesce in 10 run su 10.
- **Scenari funzionali:** 12 su 12 conformi all'atteso, 83.195 token in tutto.
- **Docker:** ciclo completo, controlli HTTP (61/61), porte solo locali e isolamento verificati su Windows (Docker Desktop) e su Linux (Docker Engine 29.10, Ubuntu 24.04).

In `evidence/functional-tests/` ci sono i 12 scenari della traccia eseguiti con il modello reale (richiesta, esito atteso e ottenuto, audit, tool call, stato del database, token, screenshot); `RIEPILOGO.md` li riassume in una tabella. In `evidence/docker/` ci sono le prove in container.

### Verifica delle evidenze

Gli hash dei file in `evidence/` si controllano senza altri strumenti. PowerShell:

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

Se compare solo `Verifica completata`, tutti i file corrispondono.

---

## Limiti principali

- Il mittente è verificato contro l'elenco dei contatti autorizzati, senza SPF, DKIM o DMARC.
- L'intento del cliente si riconosce con regole su espressioni note: una richiesta scritta in modo diverso non produce eccezioni.
- L'hash del piano non è firmato e l'audit non è protetto da manomissioni: proteggono da errori, non da chi può scrivere nel database.
- `run_agent` crea i tre server MCP nel proprio processo: la separazione riguarda i tool esposti. I server isolati in container sono provati a parte, ma l'harness non vi si collega.
- **F-08:** il cookie di sessione delle console viene inviato anche ad altri servizi locali su `127.0.0.1`; mitigazione: un profilo del browser dedicato. **F-24:** durante una raffica di login, un accesso riuscito azzera anche i tentativi errati ancora in verifica. Entrambe di gravità bassa, dichiarate e non corrette.
- In Docker, se il gateway cade e lo riavvia il motore, le console si riagganciano con `docker compose --profile console restart gateway`.
- **F-30:** in Docker le console hanno una route verso l'esterno, anche se al sistema serve solo il modello sull'ospite. Una rete interna toglierebbe anche l'accesso al modello: servirebbe un filtro dell'uscita sull'ospite. I server MCP in container non hanno rete.

---

## Documentazione

- [`TOOLS.md`](TOOLS.md): i sette tool MCP, con schemi di uscita, errori ed esempi.
- `evidence/functional-tests/RIEPILOGO.md`: esiti, tool call e token dei 12 scenari.
- Relazione di progetto: analisi, architettura, diagrammi UML ed ER, controlli di sicurezza, Docker, verifiche, red team, limiti e sviluppi.

---

## Uso di assistenti AI

Nello sviluppo sono stati usati Microsoft Copilot (fase iniziale), Claude (codice, test, revisione) e Claude Code (red team, verifiche, sviluppo di funzionalità). Ogni modifica è stata esaminata prima di essere accettata e tutti i commit sono stati fatti a mano. La relazione descrive come sono stati usati e gli errori corretti.
