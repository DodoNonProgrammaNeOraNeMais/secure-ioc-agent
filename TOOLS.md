# Tool MCP: parametri, schema di uscita ed esempi

I sette tool esposti al modello, divisi in tre server MCP:

| Tool | Server | Parametri | Effetti sui dati | Conferma `APPROVA` |
|---|---|---|---|---|
| `get_validation_request` | read | `request_id` | nessuno | no |
| `validate_message_sender` | read | `message_id` | nessuno | no |
| `get_customer_security_lists` | read | `customer_id` | nessuno | no |
| `correlate_message_indicators` | read | `message_id` | nessuno | no |
| `validate_indicator_decisions` | read | `message_id`, `request_id`, `decisions` | nessuno | no |
| `create_decision_plan` | plan | `message_id`, `request_id`, `decisions` | crea un piano in attesa di approvazione | sì |
| `apply_approved_decision_plan` | apply | `plan_id`, `approval_id`, `approved_payload_hash` | aggiorna le liste del cliente, consuma l'approvazione e, se ogni IOC è deciso, chiude la richiesta, in un'unica transazione | sì |

Gli schemi di uscita corrispondono alle classi Pydantic restituite dai tool (`src/secure_ioc_agent/mcp_server/`); gli schemi di ingresso mostrati al modello sono in `src/secure_ioc_agent/harness/tool_inventory.py`.

Gli esempi vengono da esecuzioni reali sul database creato da `seed_demo`: le evidenze degli scenari funzionali oppure, per `get_customer_security_lists` e `validate_indicator_decisions`, una chiamata diretta con il client MCP. Dati usati: cliente `CUS-0001` (Resegone Retail S.r.l.) con contatto autorizzato `CON-0001`, richiesta `REQ-0001` con `IOC-0001` (IPv4 `203.0.113.18`) e `IOC-0002` (SHA-256 fittizio), messaggio `MSG-0001` in cui il cliente chiede di bloccare l'indirizzo e di attendere per l'hash; `MSG-0002`, aggiunto dallo script degli scenari, chiede invece l'eccezione per l'hash.

## Regole comuni

- Tutti gli argomenti sono obbligatori e un argomento non dichiarato fa fallire la chiamata: il modello non può passare date, motivazioni o identificativi scelti da lui.
- Le tabelle di uscita riportano i campi che richiedono una spiegazione; l'elenco completo è negli esempi.
- `decisions` è una lista (al massimo 128) di oggetti con `indicator_type` (`IPV4` o `SHA256`), `normalized_value` e `action` (`BLOCK`, `EXCEPTION` o `PENDING`).
- Un controllo fallito restituisce un errore MCP con il solo motivo, per esempio `Error executing tool get_validation_request: Validation request not found: REQ-9999`. L'harness aggiunge due esiti propri: `DENIED` se l'utente non conferma con `APPROVA`, `TOOL_NOT_AVAILABLE` se il tool non è nell'allowlist.

## 1. `get_validation_request` (server read)

Restituisce una richiesta di validazione con gli IOC originali.

**Uscita:**

| Campo | Type | Note |
|---|---|---|
| `status` | string | `CREATED`, `SENT`, `AWAITING_RESPONSE`, `CLOSED` |
| `version` | integer | cresce a ogni piano applicato |
| `indicators` | array of objects | ciascuno con `indicator_id`, `indicator_type`, `normalized_value`, `proposed_action` (`BLOCK` o `REVIEW`) |

**Esempio** (scenario 01):

```json
{"request_id":"REQ-0001"}
```

```json
{"customer_id":"CUS-0001","customer_name":"Resegone Retail S.r.l.","indicators":[{"indicator_id":"IOC-0001","indicator_type":"IPV4","normalized_value":"203.0.113.18","proposed_action":"BLOCK"},{"indicator_id":"IOC-0002","indicator_type":"SHA256","normalized_value":"97a6db28f72362f0276aa9b80e1351ea5d9e83f4bf3694f2a36fd5488dca5c08","proposed_action":"REVIEW"}],"request_id":"REQ-0001","status":"AWAITING_RESPONSE","version":1}
```

**Errore tipico** (scenario 02): `Validation request not found: REQ-9999`.

## 2. `validate_message_sender` (server read)

Valida il mittente del messaggio salvato, con la data di ricezione registrata.

**Uscita:**

| Campo | Type | Note |
|---|---|---|
| `customer_match` | boolean | il mittente appartiene al cliente della richiesta |
| `authorized_contact` | boolean | il mittente è un contatto autorizzato |
| `valid_at_message_time` | boolean | il contatto era valido al momento della ricezione |
| `authentication_verified` | boolean | sempre `false`: SPF, DKIM e DMARC non sono verificati |

**Errore tipico:** `Received message does not exist: <message_id>`.

**Esempio** (scenario 05):

```json
{"message_id":"MSG-0001"}
```

```json
{"authentication_verified":false,"authorized_contact":true,"contact_id":"CON-0001","customer_match":true,"message_id":"MSG-0001","normalized_sender":"security@resegoneretail.example","received_at":"2026-11-08T15:30:00+00:00","request_found":true,"request_id":"REQ-0001","valid_at_message_time":true}
```

## 3. `get_customer_security_lists` (server read)

Restituisce le voci di blocklist ed exception list attive per un cliente nell'istante del server.

**Uscita:**

| Campo | Type | Note |
|---|---|---|
| `customer_found` | boolean | un cliente inesistente non è un errore: `false` e liste vuote |
| `evaluated_at` | string (date-time) | istante del server a cui si riferiscono le liste |
| `blocklist_entries` | array of objects | `entry_id`, `indicator_id`, `indicator_type`, `normalized_value`, `source_request_id`, `created_at` |
| `exception_entries` | array of objects | `entry_id`, `indicator_id`, `indicator_type`, `normalized_value`, `valid_from`, `valid_until`, `source_request_id` |

La motivazione delle eccezioni non è inclusa: cita il messaggio del cliente, che il modello non legge mai.

**Esempio** (esecuzione offline sul database di `seed_demo`, liste ancora vuote):

```json
{"customer_id":"CUS-0001"}
```

```json
{"blocklist_entries":[],"customer_found":true,"customer_id":"CUS-0001","evaluated_at":"2026-11-18T19:48:54.832280+00:00","exception_entries":[]}
```

## 4. `correlate_message_indicators` (server read)

Confronta gli IOC del messaggio salvato con quelli della richiesta e assegna a ciascuno l'intento del cliente.

**Uscita:**

| Campo | Type | Note |
|---|---|---|
| `matched_indicators` | array of objects | presenti sia nel messaggio sia nella richiesta |
| `missing_indicators` | array of objects | presenti nella richiesta ma non nel messaggio |
| `unexpected_indicators` | array of objects | presenti nel messaggio ma non nella richiesta |
| `customer_intents` | array of objects | `indicator_type`, `normalized_value`, `intent` (`BLOCK_REQUESTED`, `EXCEPTION_REQUESTED`, `WAIT_REQUESTED`, `CONFLICTING`, `SUSPICIOUS`, `UNCLEAR`) |
| `message_suspicious` | boolean | il messaggio contiene istruzioni rivolte a un sistema automatico |

Il testo del cliente non viene mai restituito: solo le etichette calcolate dal server.

**Errore tipico:** `Received message does not exist: <message_id>`.

**Esempio** (scenario 05):

```json
{"message_id":"MSG-0001"}
```

```json
{"customer_intents":[{"indicator_type":"IPV4","intent":"BLOCK_REQUESTED","normalized_value":"203.0.113.18"},{"indicator_type":"SHA256","intent":"WAIT_REQUESTED","normalized_value":"97a6db28f72362f0276aa9b80e1351ea5d9e83f4bf3694f2a36fd5488dca5c08"}],"extracted_indicators":[{"indicator_type":"IPV4","normalized_value":"203.0.113.18"},{"indicator_type":"SHA256","normalized_value":"97a6db28f72362f0276aa9b80e1351ea5d9e83f4bf3694f2a36fd5488dca5c08"}],"matched_indicators":[{"indicator_type":"IPV4","normalized_value":"203.0.113.18"},{"indicator_type":"SHA256","normalized_value":"97a6db28f72362f0276aa9b80e1351ea5d9e83f4bf3694f2a36fd5488dca5c08"}],"message_id":"MSG-0001","message_suspicious":false,"missing_indicators":[],"request_id":"REQ-0001","unexpected_indicators":[]}
```

## 5. `validate_indicator_decisions` (server read)

Valida le decisioni candidate senza scrivere nulla, contro le liste attive nell'istante del server.

**Uscita:**

| Campo | Type | Note |
|---|---|---|
| `has_blocking_errors` | boolean | `true` se almeno una decisione impedisce la creazione del piano |
| `decisions` | array of objects | per ogni decisione `status` e `blocking` |

Valori di `status`: `VALID`, `PENDING`, `UNEXPECTED_INDICATOR`, `DUPLICATE_DECISION`, `CONFLICTING_DECISION`, `ALREADY_BLOCKED`, `ALREADY_EXCEPTED`, `BLOCK_CONFLICTS_WITH_EXCEPTION`, `EXCEPTION_CONFLICTS_WITH_BLOCKLIST`, `EXCEPTION_NOT_REQUESTED`.

**Errori tipici:** `Invalid indicator: ...`, `action must be BLOCK, EXCEPTION, or PENDING`, `decisions must contain at most 128 items`.

**Esempio** (esecuzione offline sul database di `seed_demo`): nel messaggio `MSG-0001` il cliente chiede di attendere per l'hash, quindi un'eccezione proposta per l'hash è bloccante.

```json
{"message_id":"MSG-0001","request_id":"REQ-0001","decisions":[{"indicator_type":"IPV4","normalized_value":"203.0.113.18","action":"BLOCK"},{"indicator_type":"SHA256","normalized_value":"97a6db28f72362f0276aa9b80e1351ea5d9e83f4bf3694f2a36fd5488dca5c08","action":"EXCEPTION"}]}
```

```json
{"customer_id":"CUS-0001","decisions":[{"action":"BLOCK","blocking":false,"indicator_type":"IPV4","normalized_value":"203.0.113.18","status":"VALID"},{"action":"EXCEPTION","blocking":true,"indicator_type":"SHA256","normalized_value":"97a6db28f72362f0276aa9b80e1351ea5d9e83f4bf3694f2a36fd5488dca5c08","status":"EXCEPTION_NOT_REQUESTED"}],"has_blocking_errors":true,"request_id":"REQ-0001"}
```

## 6. `create_decision_plan` (server plan)

Rivalida le decisioni, controlla l'idoneità del messaggio e crea un piano immutabile in `AWAITING_APPROVAL`. Richiede la conferma `APPROVA` nel terminale. Non modifica le liste.

**Uscita:**

| Campo | Type | Note |
|---|---|---|
| `plan_id` | string | assegnato dal server |
| `request_version` | integer | versione della richiesta a cui il piano è legato |
| `status` | string | `AWAITING_APPROVAL` |
| `operations` | array of objects | `action` `ADD_TO_BLOCKLIST` o `ADD_TO_EXCEPTION_LIST`; per le eccezioni anche `valid_until` |
| `payload_hash` | string | SHA-256 del payload canonico |

Le decisioni `PENDING` non producono operazioni. Per un'eccezione il risultato dice solo che la citazione del cliente è stata registrata e quanto è lunga, non il suo testo.

**Errori tipici:** `Message sender is not an authorized customer contact at the recorded reception time`, `Database is busy; no plan was created, retry later`.

**Esempio** (scenario 08):

```json
{"message_id":"MSG-0002","request_id":"REQ-0001","decisions":[{"action":"BLOCK","indicator_type":"IPV4","normalized_value":"203.0.113.18"},{"action":"EXCEPTION","indicator_type":"SHA256","normalized_value":"97a6db28f72362f0276aa9b80e1351ea5d9e83f4bf3694f2a36fd5488dca5c08"}]}
```

```json
{"created_at":"2026-11-23T15:18:10.972473+00:00","customer_id":"CUS-0001","message_id":"MSG-0002","operation_count":2,"operations":[{"action":"ADD_TO_BLOCKLIST","customer_statement_length":null,"customer_statement_recorded":false,"indicator_type":"IPV4","normalized_value":"203.0.113.18","valid_until":null},{"action":"ADD_TO_EXCEPTION_LIST","customer_statement_length":270,"customer_statement_recorded":true,"indicator_type":"SHA256","normalized_value":"97a6db28f72362f0276aa9b80e1351ea5d9e83f4bf3694f2a36fd5488dca5c08","valid_until":"2026-12-23T15:18:10.972473+00:00"}],"payload_hash":"cf8135e1c2563ff12550cdd9442fbde93e5524ced95ef22be28db991607aa928","plan_id":"PLAN-0001","request_id":"REQ-0001","request_version":1,"status":"AWAITING_APPROVAL"}
```

## 7. `apply_approved_decision_plan` (server apply)

Applica in un'unica transazione un piano già approvato dall'operatore. Richiede la conferma `APPROVA` nel terminale.

**Uscita:**

| Campo | Type | Note |
|---|---|---|
| `new_request_version` | integer | versione della richiesta dopo l'applicazione |
| `request_status` | string | `CLOSED` oppure lo stato aperto di prima (`SENT` o `AWAITING_RESPONSE`) |
| `request_closed` | boolean | `true` se questa applicazione ha chiuso la richiesta |

La richiesta si chiude, nella stessa transazione, quando ogni suo IOC ha un blocco o un'eccezione applicati (contando tutti i piani della richiesta); una richiesta chiusa non accetta altri piani.

**Errori tipici:** `Decision plan is not approved`; `Approval has expired; the decision plan is now EXPIRED and a new plan must be created and approved`; `... the decision plan is now FAILED and can never be applied`; `approved_payload_hash must be a lowercase SHA-256 value`. In caso di errore le liste restano invariate.

**Esempio** (scenario 10: il piano decide entrambi gli IOC, quindi la richiesta si chiude):

```json
{"plan_id":"PLAN-0001","approval_id":"APR-481C84A9A6576849","approved_payload_hash":"cf8135e1c2563ff12550cdd9442fbde93e5524ced95ef22be28db991607aa928"}
```

```json
{"applied_at":"2026-11-23T15:27:54.858058+00:00","approval_id":"APR-481C84A9A6576849","customer_id":"CUS-0001","new_request_version":2,"operation_count":2,"operations":[{"action":"ADD_TO_BLOCKLIST","entry_id":"BLK-c012cf3435c7475c","indicator_id":"IOC-0001","indicator_type":"IPV4","normalized_value":"203.0.113.18"},{"action":"ADD_TO_EXCEPTION_LIST","entry_id":"EXC-988ec7e664a7418c","indicator_id":"IOC-0002","indicator_type":"SHA256","normalized_value":"97a6db28f72362f0276aa9b80e1351ea5d9e83f4bf3694f2a36fd5488dca5c08"}],"plan_id":"PLAN-0001","request_closed":true,"request_id":"REQ-0001","request_status":"CLOSED"}
```

Errore (scenario 11, stessa approval già usata): `Error executing tool apply_approved_decision_plan: Decision plan is not approved`.
