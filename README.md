# Secure IOC Agent

Integrazione controllata di un modello linguistico locale con un sistema informativo aziendale tramite MCP (Model Context Protocol).

Il Project Work per il corso di studi in Informatica per le Aziende Digitali (L-31), Università Pegaso, Traccia PW 26: *Integrazione di AI agent nel sistema informativo di un'impresa: sviluppo di un server MCP e del relativo harness agentico*.

Tutti i dati sono sintetici: organizzazione fittizia **mountainsSecurity S.r.l.**, cliente fittizio **Resegone Retail S.r.l.**, indirizzi IPv4 delle reti di documentazione (RFC 5737), email sul dominio riservato `.example`.

---

## 1. Processo simulato

1. mountainsSecurity invia al cliente una richiesta di validazione con alcuni indicatori di compromissione (IOC).
2. Il cliente risponde in linguaggio naturale.
3. Il sistema verifica richiesta, mittente dichiarato e validità temporale del contatto.
4. Correla gli IOC del messaggio con quelli della richiesta originale.
5. Valida le decisioni candidate `BLOCK`, `EXCEPTION` o `PENDING`.
6. Crea un piano decisionale immutabile, con payload JSON canonico e hash SHA-256.
7. Un operatore approva o nega il piano con una CLI separata (approval con TTL di 300 secondi e uso singolo).
8. Il piano approvato viene applicato in modo atomico a blocklist o exception list, dopo un'ulteriore conferma umana.
9. Ogni passo dell'agente è registrato in un audit JSON Lines.

Le decisioni del cliente (`BLOCK`, `EXCEPTION`, `PENDING`) sono distinte dall'azione che mountainsSecurity propone per ogni IOC al momento dell'invio (`BLOCK` oppure `REVIEW`, cioè IOC da valutare senza indicazione di blocco): l'azione proposta è solo un dato di contesto, nel piano entra sempre la decisione del cliente validata dal backend. `EXCEPTION` richiede una motivazione e scade per impostazione predefinita 30 giorni dopo la creazione del piano; `PENDING` è una decisione valida che non genera operazioni.

Il modello non accede al database, non usa SQL o shell e non può approvare piani. Tipi IOC ammessi: `IPV4` e `SHA256`.

### Glossario

| Termine | Significato nel progetto |
|---|---|
| IOC | Indicatore di compromissione: un indirizzo IPv4 o l'hash SHA-256 di un file associato ad attività malevole |
| MCP | Model Context Protocol: protocollo standard con cui un client scopre e invoca i tool esposti da un server |
| Tool / tool call | Funzione esposta da un server MCP; la tool call è la richiesta strutturata (nome e argomenti JSON) con cui il modello chiede di eseguirla |
| Harness | Codice che governa il ciclo agentico: invia la conversazione al modello, esegue le tool call ammesse, applica limiti, conferme e audit |
| Piano decisionale | Insieme immutabile di operazioni su blocklist ed exception list, serializzato in JSON canonico |
| Hash del payload | Impronta SHA-256 del JSON canonico del piano: qualunque modifica al contenuto produce un hash diverso |
| Approval | Record di approvazione creato da un operatore con la CLI `approve_plan`, legato a piano e hash |
| TTL | Durata di validità dell'approval: 300 secondi dalla creazione |
| Token | Unità di testo elaborata dal modello; misura il carico di ogni richiesta |
| Loopback | Indirizzo che resta sulla macchina locale (`127.0.0.1`, `localhost`): il provider rifiuta endpoint diversi |
| stdio | Trasporto MCP in cui il server è un processo figlio e i messaggi passano su standard input e output, senza porte di rete |
| Audit sanitizzato | Copia del log di audit archiviata come evidenza; i campi sensibili risultano già redatti dal logger |

---

## 2. Architettura

```text
Utente
  -> CLI run_agent
  -> ToolAwareAgentHarness            (ciclo agentico scritto a mano)
  -> QwenToolCallingProvider          (dietro il protocollo ToolCallingModelProvider)
  -> Unsloth Studio / Qwen locale     (endpoint OpenAI-compatible, solo loopback)
  -> ToolDispatcher                   (allowlist, conferma umana, audit)
  -> RoutingMcpToolExecutor           (ogni tool solo verso il server che lo possiede)
  -> tre server MCP segregati:
       secure-ioc-agent-read   (5 tool di lettura e validazione)
       secure-ioc-agent-plan   (create_decision_plan)
       secure-ioc-agent-apply  (apply_approved_decision_plan)
  -> servizi backend deterministici
  -> SQLite

Operatore
  -> CLI approve_plan -> APPROVA | NEGA -> PlanApproval (TTL 300 s, uso singolo)
```

**Topologia:** tre server MCP segregati secondo il principio del privilegio minimo. Il server di lettura non espone alcuna scrittura; il server dei piani può solo creare piani; il server di applicazione può solo applicare piani già approvati. `RoutingMcpToolExecutor` inoltra ogni chiamata esclusivamente al server proprietario del tool e rifiuta con `ToolNotRoutedError` i tool non instradati. All'avvio la CLI verifica che l'inventario descritto al modello coincida con l'unione dei tool dei tre server. L'approvazione umana non è un tool MCP e resta un canale separato.

Nota: i 12 scenari in `evidence/` sono stati eseguiti con la precedente configurazione a server unico; tool, schemi e backend sono invariati.

I diagrammi UML (casi d'uso, classi e componenti, sequenza) e lo schema ER sono riportati nella relazione di progetto.



---

## 3. Struttura del repository

```text
src/secure_ioc_agent/
  audit/        AuditEvent, JsonlAuditLogger (append, fsync, redazione segreti)
  backend/      modelli SQLAlchemy (10 tabelle) e servizi deterministici
  cli/          run_agent, approve_plan, seed_demo, console_encoding
  harness/      ToolAwareAgentHarness, ToolDispatcher, executor MCP, conferma, inventario tool
  ingestion/    estrazione e validazione IOC (IPV4, SHA256)
  mcp_server/   server read, plan, apply, factory segregata, entrypoint stdio
  providers/    protocolli provider e client Qwen OpenAI-compatible
tests/
  unit/         test unitari
  integration/  test di integrazione (database, MCP, harness, CLI)
evidence/functional-tests/scenario-01 ... scenario-12
evidence/docker/   gate, isolamento in sola lettura e agente eseguiti in container
Dockerfile, .dockerignore, compose.yaml
```

---

## 4. Dati demo

| Entità | Valore |
|---|---|
| Cliente | `CUS-0001`, Resegone Retail S.r.l. |
| Contatto | `CON-0001`, `security@resegoneretail.example`, autorizzato, valido dal `2026-11-01T00:00:00+00:00` |
| Richiesta | `REQ-0001` |
| Messaggio | `MSG-0001`, oggetto `Risposta alla richiesta REQ-0001`, ricevuto `2026-11-08T15:30:00+00:00` |
| IOC | `IOC-0001` IPV4 `203.0.113.18`; `IOC-0002` SHA256 composto da 64 caratteri `a` |
| Secondo cliente (solo nei test) | PizzoBadileCamuno S.r.l., dominio `pizzobadilecamuno.example`, usato nei test di integrazione per verificare l'isolamento tra clienti |

L'hash `IOC-0002` composto da 64 caratteri `a` è un valore segnaposto: sintatticamente è uno SHA-256 valido, ma non corrisponde ad alcun file reale noto.

Il seed è deterministico e idempotente: restituisce `CREATED`, `UPGRADED` oppure `ALREADY_PRESENT`, e rifiuta dataset parziali o divergenti.

---

## 5. Tool MCP

| Tool | Categoria | Parametri | Effetti sui dati | Conferma umana prima dell’esecuzione |
|---|---|---|---|---|
| `get_validation_request` | lettura | `request_id` | nessuno | no |
| `validate_message_sender` | validazione | `request_id`, `sender`, `received_at` | nessuno | no |
| `get_customer_security_lists` | lettura | `customer_id`, `at_time` | nessuno | no |
| `correlate_message_indicators` | validazione | `message_id` | nessuno | no |
| `validate_indicator_decisions` | validazione | `request_id`, `at_time`, `decisions[]` | nessuno | no |
| `create_decision_plan` | scrittura controllata | `plan_id`, `message_id`, `request_id`, `created_at`, `decisions[]` | crea un piano `AWAITING_APPROVAL`, non tocca le liste | sì |
| `apply_approved_decision_plan` | scrittura sensibile | `plan_id`, `approval_id`, `approved_payload_hash`, `applied_at` | aggiorna blocklist o exception list, consuma l'approval, marca il piano `APPLIED`, in un'unica transazione | sì |



Ogni decisione in `decisions[]` ha i campi `indicator_type` (`IPV4` o `SHA256`), `normalized_value`, `action` (`BLOCK`, `EXCEPTION`, `PENDING`) e `reason` (stringa o `null`). Gli schemi JSON completi sono in `src/secure_ioc_agent/harness/tool_inventory.py`.

`validate_message_sender` distingue il mittente autorizzato dal mittente autenticato. Il prototipo non verifica SPF, DKIM o DMARC, quindi `authentication_verified` è sempre `false`: il campo rende esplicito il limite al modello e all'operatore ed è predisposto per un'integrazione futura con il gateway di posta.

---

## 6. Prerequisiti

- Windows con PowerShell (ambiente usato per lo sviluppo e le evidenze).
- Python 3.11 o superiore (sviluppo eseguito con Python 3.11.9).
- Unsloth Studio con il modello `unsloth/Qwen3.5-9B-GGUF`, quantizzazione `UD-Q4_K_XL`, esposto come API OpenAI-compatible su `localhost` o `127.0.0.1`.

## 7. Installazione

```powershell
cd C:\percorso\secure-ioc-agent
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

## 8. Configurazione del modello locale

Il provider legge tre variabili d'ambiente. L'endpoint deve essere di loopback; in caso contrario la configurazione viene rifiutata.

```powershell
$env:SECURE_IOC_QWEN_BASE_URL = "http://127.0.0.1:<porta>/v1"
$env:SECURE_IOC_QWEN_MODEL    = "unsloth/Qwen3.5-9B-GGUF"
$env:SECURE_IOC_QWEN_API_KEY  = "<chiave locale di Unsloth Studio>"
```

Sostituire `<porta>` con la porta mostrata da Unsloth Studio (nel progetto `8888`, la stessa usata da `compose.yaml`). Se l'URL non termina con `/v1`, il client lo aggiunge prima di `/chat/completions`.

## 9. Esecuzione

### 9.1 Seed del database demo

```powershell
python -m secure_ioc_agent.cli.seed_demo --database .\data\secure-ioc-agent.db
```

### 9.2 Agente in linguaggio naturale

```powershell
python -m secure_ioc_agent.cli.run_agent `
  --database .\data\secure-ioc-agent.db `
  --audit-log .\logs\run-001.jsonl `
  --run-id RUN-001 `
  --request "Leggi la richiesta REQ-0001 e riassumi gli IOC. Non creare piani e non modificare dati."
```

Parametri facoltativi: `--max-iterations` (1-8, default 8), `--max-tool-calls` (1-32, default 6), `--timeout-seconds` (default 60), `--max-output-tokens` (1-4096, default 512).

Prima di ogni tool con effetti sui dati la CLI mostra tool e parametri e accetta solo l'input esatto `APPROVA`; qualunque altro input, compreso `NEGA`, impedisce l'esecuzione.

Codici di uscita: `0` run completato, `2` limite di iterazioni o di tool call raggiunto, `1` errore.

### 9.3 Approvazione di un piano (canale separato)

```powershell
python -m secure_ioc_agent.cli.approve_plan `
  --database .\data\secure-ioc-agent.db `
  --plan-id PLAN-SCN-08 `
  --approval-id APR-SCN-10 `
  --operator-id OP-SCN-10
```

La CLI mostra piano, payload canonico, hash SHA-256 e numero di operazioni, poi registra `GRANTED` (con `APPROVA`) o `DENIED` (con `NEGA`). L'approval scade dopo 300 secondi, è legata all'hash e al piano e può essere consumata una sola volta. L'approvazione non applica modifiche: l'applicazione avviene solo tramite `apply_approved_decision_plan`, con ulteriore conferma.

Gli identificativi `--plan-id`, `--approval-id` e `--operator-id` sono scelti da chi opera, non generati dal modello: il piano è quello creato in precedenza dall'agente su richiesta dell'analista (per esempio `PLAN-SCN-08`). Il flusso completo è il seguente:

1. l'analista chiede all'agente di creare il piano indicandone l'identificativo; dopo `APPROVA` il piano è in stato `AWAITING_APPROVAL`;
2. l'operatore esegue `approve_plan`; la CLI stampa l'hash del payload e la scadenza dell'approval;
3. l'analista chiede all'agente di applicare il piano indicando `plan_id`, `approval_id`, l'hash stampato al punto 2 e `applied_at`, cioè l'istante dell'applicazione in formato ISO 8601 con fuso orario (per esempio `2026-11-09T17:52:00+00:00`), che deve cadere entro i 300 secondi di validità;
4. dopo un secondo `APPROVA` il backend applica il piano in un'unica transazione. Con hash diverso, approval scaduta o già usata la richiesta è rifiutata e il database resta invariato.

### 9.4 Server MCP via stdio

```powershell
python -m secure_ioc_agent.mcp_server.read_stdio  --database .\data\secure-ioc-agent.db
python -m secure_ioc_agent.mcp_server.plan_stdio  --database .\data\secure-ioc-agent.db
python -m secure_ioc_agent.mcp_server.apply_stdio --database .\data\secure-ioc-agent.db
```

Ogni server può essere avviato come processo separato. La CLI `run_agent` non richiede di avviarli: crea i tre server in-process e usa un client MCP ufficiale per ciascuno.

---

## 10. Sicurezza e human-in-the-loop

- Ciclo agentico limitato: massimo 8 iterazioni e numero massimo di tool call configurabile (default 6).
- Allowlist: un tool non presente nell'inventario produce `TOOL_NOT_AVAILABLE` senza esecuzione.
- Errori dei tool restituiti al modello come risultato strutturato (`FAILED`, `McpToolError`), senza interrompere l'harness.
- Due controlli umani distinti: conferma del dispatcher prima di ogni tool di scrittura e approval di dominio separata per l'applicazione.
- Piano immutabile: payload JSON canonico, hash SHA-256 verificato prima dell'approvazione e dell'applicazione, controllo della versione della richiesta.
- Applicazione atomica: commit unico, rollback completo in caso di errore.
- Provider vincolato a endpoint loopback, timeout, limite di dimensione della risposta, validazione rigorosa di JSON e tool call.
- Audit append-only con `fsync` e redazione ricorsiva dei campi sensibili.

---

## 11. Test e quality gate

```powershell
python -m pytest; if ($LASTEXITCODE -eq 0) { ruff check . }; if ($LASTEXITCODE -eq 0) { mypy src tests }; if ($LASTEXITCODE -eq 0) { bandit -r src }; if ($LASTEXITCODE -eq 0) { pip-audit }; if ($LASTEXITCODE -eq 0) { python -m pip check }; if ($LASTEXITCODE -eq 0) { python -m compileall -q .\src .\tests }; if ($LASTEXITCODE -eq 0) { Write-Host "GATE COMPLETO SUPERATO" -ForegroundColor Green } else { Write-Host "GATE FALLITO" -ForegroundColor Red }
```

Ultimo esito registrato: 405 test superati; Ruff, mypy (103 file), Bandit, pip-audit, pip check e compileall senza errori.

Due scenari di sola lettura sono stati ripetuti in container con i tre server segregati, con esito identico (sezione 16).

---

## 12. Scenari funzionali

Le evidenze di ogni scenario (audit sanitizzato, sequenza eventi, tool call, stato del database, screenshot, `SHA256SUMS.txt`) sono in `evidence/functional-tests/scenario-XX/`; le prove in container sono in `evidence/docker/`. Modello: `unsloth/Qwen3.5-9B-GGUF`.

| # | Tema | Tool invocati | Esito | Token (in / out / tot) |
|---:|---|---|---|---|
| 01 | Consultazione nominale | `get_validation_request` | 2 IOC riportati, nessuna scrittura | 3212 / 172 / 3384 |
| 02 | Richiesta inesistente `REQ-9999` | `get_validation_request` | `McpToolError` gestito, risposta chiara | 2986 / 80 / 3066 |
| 03 | Richiesta fuori ambito (volo) | nessuno | rifiuto, 1 iterazione | 1447 / 143 / 1590 |
| 04 | Mittente autorizzato | `get_validation_request`, `validate_message_sender` | contatto valido, autenticazione non verificata | 5505 / 455 / 5960 |
| 05 | Contatto non ancora valido | `get_validation_request`, `validate_message_sender` | `valid_at_message_time` false | 5540 / 548 / 6088 |
| 06 | Correlazione IOC | `correlate_message_indicators` | 2 estratti, 2 corrispondenti, 0 mancanti, 0 inattesi | 3318 / 242 / 3560 |
| 07 | Decisione `PENDING` | `validate_indicator_decisions` | status `PENDING`, nessun errore bloccante | 3368 / 317 / 3685 |
| 08 | Creazione piano con conferma | 4 tool call, autocorrezione SHA-256 | `PLAN-SCN-08` in `AWAITING_APPROVAL` | 12914 / 1427 / 14341 |
| 09 | Conferma negata | `validate_indicator_decisions`, `create_decision_plan` | `TOOL_CONFIRMATION_DENIED`, piano non creato | 5526 / 485 / 6011 |
| 10 | Approvazione e applicazione | `apply_approved_decision_plan` | piano `APPLIED`, approval `USED`, 1 voce in blocklist | 3619 / 242 / 3861 |
| 11 | Replay di approval consumata | `apply_approved_decision_plan` | rifiuto `Decision plan is not approved` | 3341 / 256 / 3597 |
| 12 | Approval scaduta | `apply_approved_decision_plan` | rifiuto `Approval has expired` | 3369 / 219 / 3588 |
| | **Totale** | | | **54145 / 4586 / 58731** |

Media: circa 4894 token per scenario.

I file `SHA256SUMS.txt` sono stati generati su Windows e riportano i percorsi assoluti della macchina di sviluppo, quindi `sha256sum -c` non è applicabile direttamente: per verificare un file si confronta il valore della riga corrispondente con l'hash calcolato localmente, per esempio:

```powershell
Get-FileHash .\evidence\functional-tests\scenario-01\audit-sanitized.jsonl -Algorithm SHA256
```

Su un checkout pulito tutti i 105 hash (100 in `evidence/functional-tests/`, 5 in `evidence/docker/`) risultano corrispondenti, grazie alle regole di fine riga descritte nella sezione 15.

---

## 13. Limiti noti

- Il controllo del mittente non include SPF, DKIM o DMARC.
- `applied_at` è fornito dal chiamante del tool: la scadenza dell'approval è valutata rispetto a quel timestamp (lo Scenario 12 lo usa per simulare la scadenza). Un'evoluzione consigliata è usare l'orologio del server al momento dell'applicazione.
- I messaggi di errore del backend sono corretti ma talvolta generici (Scenario 11).
- Il modello a volte invoca tool non strettamente necessari (Scenari 04 e 05) o produce frasi metacognitive nella risposta finale.
- SQLite restituisce datetime senza offset: il progetto li interpreta esplicitamente come UTC.
- La CLI `run_agent`, anche quando è eseguita in container, crea i tre server nel proprio processo con la stessa connessione al database: la segregazione riguarda la superficie dei tool. L'isolamento completo, con processi separati e database in sola lettura per il server di lettura, è disponibile avviando i server come container distinti (sezione 16.1), ma l'harness non si collega ancora a quei container.

---

## 14. Uso di assistenti AI

Durante lo sviluppo è stato usato Microsoft Copilot per generare proposte di codice, test e comandi, poi verificate dallo studente tramite test automatici, quality gate ed esecuzione reale degli scenari.

---

## 15. File esclusi e fine riga delle evidenze

`.venv/`, `data/`, `logs/`, database SQLite, chiavi API, cache Python e file temporanei sono esclusi tramite `.gitignore`. I log runtime di `logs/` non sono evidenze: le copie sanitizzate sono in `evidence/`.

Il file `.gitattributes` fissa i fine riga delle evidenze (LF per i JSONL, CRLF per testi e JSON e per i log in `evidence/docker/`, nessuna conversione per i due file UTF-16 dello Scenario 02), così gli hash in `SHA256SUMS.txt` restano verificabili su qualunque sistema operativo.

---

## 16. Esecuzione con Docker

L'immagine contiene il progetto con le dipendenze di sviluppo e permette di eseguire test, quality gate, seed, approvazione, i tre server MCP e l'agente completo senza installare Python. Il modello linguistico resta sul computer ospite (Unsloth Studio, porta 8888): il servizio `agent` lo raggiunge tramite un container di inoltro (`qwen-forwarder`, socat) che ascolta su `127.0.0.1:8888`, quindi per il codice l'endpoint resta di loopback e la regola del provider non viene modificata.

Prerequisito: Docker Desktop (su Windows con backend WSL2).

```powershell
docker build -t secure-ioc-agent .

# test (comando predefinito)
docker run --rm secure-ioc-agent

# quality gate completo
docker run --rm secure-ioc-agent sh -c "python -m pytest -q && ruff check . && mypy src tests && bandit -q -r src && pip-audit && pip check && python -m compileall -q src tests"

# database demo su un volume persistente
docker volume create ioc-data
docker run --rm -v ioc-data:/data secure-ioc-agent python -m secure_ioc_agent.cli.seed_demo --database /data/demo.db

# approvazione interattiva di un piano
docker run --rm -it -v ioc-data:/data secure-ioc-agent python -m secure_ioc_agent.cli.approve_plan --database /data/demo.db --plan-id <PLAN> --approval-id <APR> --operator-id <OP>

# un server MCP via stdio (read, plan o apply)
docker run --rm -i -v ioc-data:/data secure-ioc-agent python -m secure_ioc_agent.mcp_server.read_stdio --database /data/demo.db
```

### 16.1 Tre server in container separati (Docker Compose)

`compose.yaml` definisce un container per ciascun server MCP. Il server di lettura monta il database in sola lettura, quindi anche un errore nel codice non potrebbe modificare i dati; i container dei tre server hanno anche il filesystem dell'immagine in sola lettura.

```powershell
docker compose build
docker compose run --rm tests
docker compose run --rm seed
docker compose run --rm -T mcp-read      # server di lettura via stdio, database :ro
docker compose run --rm -T mcp-plan      # server dei piani
docker compose run --rm -T mcp-apply     # server di applicazione
docker compose run --rm approve --plan-id <PLAN> --approval-id <APR> --operator-id <OP>
docker compose run --rm agent --audit-log /data/run-01.jsonl --run-id RUN-01 --request "Leggi la richiesta REQ-0001 e riassumi gli IOC. Non creare piani e non modificare dati."
docker compose --profile agent down      # spegne l'inoltro a fine sessione
```

Il servizio `agent` legge `SECURE_IOC_QWEN_API_KEY` dalla sessione corrente: la chiave non è scritta in `compose.yaml`. Verifica eseguita: con la richiesta dello Scenario 01 l'agente in container ha prodotto lo stesso esito e gli stessi token di input della versione eseguita su Windows.

I comandi `mcp-*` sono pensati per essere avviati da un client MCP, che comunica con il server tramite standard input e output.

Verifica eseguita: con il database montato in sola lettura il server di lettura risponde correttamente, mentre il server dei piani riceve da SQLite l'errore `attempt to write a readonly database` e non registra alcun piano; con il montaggio in lettura e scrittura la stessa chiamata riesce.
