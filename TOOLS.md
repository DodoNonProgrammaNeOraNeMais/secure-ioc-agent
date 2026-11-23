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

Gli schemi di uscita sono ricavati dai modelli Pydantic dei server MCP (`src/secure_ioc_agent/mcp_server/read_server.py`, `decision_validation_tool.py`, `plan_server.py`, `apply_server.py`); gli schemi di ingresso mostrati al modello sono in `src/secure_ioc_agent/harness/tool_inventory.py`.

Gli esempi usano i dati demo creati da `seed_demo`: cliente `CUS-0001` (Resegone Retail S.r.l.), contatto autorizzato `CON-0001` (`security@resegoneretail.example`), richiesta `REQ-0001` con gli IOC `IOC-0001` (IPv4 `203.0.113.18`, azione proposta `BLOCK`) e `IOC-0002` (SHA-256 `97a6db28f72362f0276aa9b80e1351ea5d9e83f4bf3694f2a36fd5488dca5c08`, azione proposta `REVIEW`, valore che non corrisponde ad alcun file reale), messaggio `MSG-0001` in cui il cliente chiede di bloccare l'indirizzo e di attendere per l'hash. Sono presi da esecuzioni reali:

- dalle evidenze in `evidence/functional-tests/scenario-NN/tool-calls.txt`, quando il tool compare in uno scenario;
- per `get_customer_security_lists` e per l'esempio di `validate_indicator_decisions` sul messaggio `MSG-0001`, da una chiamata eseguita senza modello, con il client MCP ufficiale, su un database creato con `seed_demo`;
- per il secondo esempio di `apply_approved_decision_plan`, da una chiamata eseguita allo stesso modo su un database creato con `seed_console_demo`.

Il server di lettura apre il database in sola lettura e non crea tabelle: il database va creato prima con `seed_demo`, `seed_console_demo` o un componente che scrive.

Negli esiti JSON le chiavi compaiono in ordine alfabetico perché l'harness serializza il risultato in forma canonica.

---

## Regole comuni

**Ingressi.**

- Tutti gli argomenti sono obbligatori. Un argomento non dichiarato (per esempio `reason` o una data) fa fallire la chiamata.
- Gli identificativi (`request_id`, `message_id`, `customer_id`, `plan_id`, `approval_id`) devono essere testo stampabile, non vuoto, di al massimo 64 caratteri (spazi iniziali e finali rimossi).
- `decisions` contiene da 1 a 128 elementi, ciascuno con esattamente tre campi: `indicator_type` (`IPV4` o `SHA256`), `normalized_value` e `action` (`BLOCK`, `EXCEPTION` o `PENDING`).
- `approved_payload_hash` deve essere uno SHA-256 di 64 caratteri esadecimali minuscoli.

**Date.** Tutte le date in uscita sono di tipo string, in formato ISO 8601 con offset (`+00:00`) prodotte dall'orologio del server.

**Risultato di errore.** Quando un controllo fallisce, il server MCP non restituisce dati strutturati ma un risultato marcato come errore (`isError: true`) con un solo testo:

```text
Error executing tool <nome del tool>: <motivo>
```

L'harness lo passa al modello in questa forma (`structured_content` è `null`):

```json
{"content":"Error executing tool get_validation_request: Validation request not found: REQ-9999","error_type":"McpToolError","status":"FAILED","structured_content":null}
```

Un risultato riuscito ha invece `"status":"SUCCEEDED"`, `"error_type":null` e l'oggetto descritto sotto sia in `content` (come testo JSON) sia in `structured_content`. Altri valori possibili di `status`, prodotti dall'harness e non dai server:

| `status` | `error_type` | Quando |
|---|---|---|
| `DENIED` | `null` | l'utente non ha confermato con `APPROVA` un tool con effetti sui dati |
| `TOOL_NOT_AVAILABLE` | `ToolNotAvailableError` | tool non presente nell'allowlist |
| `FAILED` | `ToolNotRoutedError` | tool non assegnato a nessun server MCP |

Esempio di argomento non dichiarato (esecuzione offline):

```text
Error executing tool get_validation_request: 1 validation error for get_validation_request_toolArgumentsStrict
reason
  Extra inputs are not permitted [type=extra_forbidden, input_value='x', input_type=str]
```

---

## 1. `get_validation_request` (server read)

Restituisce una richiesta di validazione con gli IOC originali.

**Ingresso:** `request_id` (string).

**Uscita:**

| Campo | Tipo | Note |
|---|---|---|
| `request_id` | string | |
| `customer_id` | string | |
| `customer_name` | string | |
| `status` | string | `CREATED`, `SENT`, `AWAITING_RESPONSE`, `CLOSED` |
| `version` | integer | cresce a ogni piano applicato |
| `indicators` | array of objects | ciascuno con `indicator_id`, `indicator_type`, `normalized_value`, `proposed_action` (`BLOCK` o `REVIEW`) |

**Errore tipico:** `Validation request not found: <request_id>`.

**Esempio** (scenario 01):

```json
{"request_id":"REQ-0001"}
```

```json
{"customer_id":"CUS-0001","customer_name":"Resegone Retail S.r.l.","indicators":[{"indicator_id":"IOC-0001","indicator_type":"IPV4","normalized_value":"203.0.113.18","proposed_action":"BLOCK"},{"indicator_id":"IOC-0002","indicator_type":"SHA256","normalized_value":"97a6db28f72362f0276aa9b80e1351ea5d9e83f4bf3694f2a36fd5488dca5c08","proposed_action":"REVIEW"}],"request_id":"REQ-0001","status":"AWAITING_RESPONSE","version":1}
```

Errore (scenario 02): `Error executing tool get_validation_request: Validation request not found: REQ-9999`.

---

## 2. `validate_message_sender` (server read)

Valida il mittente del messaggio salvato, con la data di ricezione registrata.

**Ingresso:** `message_id` (string).

**Uscita:**

| Campo | Tipo | Note |
|---|---|---|
| `message_id` | string | |
| `request_id` | string | richiesta a cui il messaggio è collegato |
| `received_at` | string (date-time) | dal messaggio salvato |
| `request_found` | boolean | |
| `normalized_sender` | string or `null` | indirizzo del mittente normalizzato |
| `customer_match` | boolean | il mittente appartiene al cliente della richiesta |
| `authorized_contact` | boolean | il mittente è un contatto autorizzato |
| `valid_at_message_time` | boolean | il contatto era valido al momento della ricezione |
| `authentication_verified` | boolean | sempre `false`: SPF, DKIM e DMARC non sono verificati |
| `contact_id` | string or `null` | |

**Errore tipico:** `Received message does not exist: <message_id>`.

**Esempio** (scenario 05):

```json
{"message_id":"MSG-0001"}
```

```json
{"authentication_verified":false,"authorized_contact":true,"contact_id":"CON-0001","customer_match":true,"message_id":"MSG-0001","normalized_sender":"security@resegoneretail.example","received_at":"2026-11-08T15:30:00+00:00","request_found":true,"request_id":"REQ-0001","valid_at_message_time":true}
```

---

## 3. `get_customer_security_lists` (server read)

Restituisce le voci di blocklist ed exception list attive per un cliente nell'istante del server.

**Ingresso:** `customer_id` (string).

**Uscita:**

| Campo | Tipo | Note |
|---|---|---|
| `customer_id` | string | |
| `customer_found` | boolean | un cliente inesistente non è un errore: `false` e liste vuote |
| `evaluated_at` | string (date-time) | istante del server usato per la valutazione |
| `blocklist_entries` | array of objects | `entry_id`, `indicator_id`, `indicator_type`, `normalized_value`, `source_request_id`, `created_at` |
| `exception_entries` | array of objects | `entry_id`, `indicator_id`, `indicator_type`, `normalized_value`, `valid_from`, `valid_until` (string or `null`), `source_request_id` |

La motivazione delle eccezioni non è inclusa: cita il messaggio del cliente, che il modello non legge mai.

**Esempio** (esecuzione offline sul database di `seed_demo`, liste ancora vuote):

```json
{"customer_id":"CUS-0001"}
```

```json
{"blocklist_entries":[],"customer_found":true,"customer_id":"CUS-0001","evaluated_at":"2026-11-18T19:48:54.832280+00:00","exception_entries":[]}
```

---

## 4. `correlate_message_indicators` (server read)

Confronta gli IOC del messaggio salvato con quelli della richiesta e assegna a ciascuno l'intento del cliente.

**Ingresso:** `message_id` (string).

**Uscita:**

| Campo | Tipo | Note |
|---|---|---|
| `message_id` | string | |
| `request_id` | string | |
| `extracted_indicators` | array of objects | IOC trovati nel messaggio (`indicator_type`, `normalized_value`) |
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

---

## 5. `validate_indicator_decisions` (server read)

Valida le decisioni candidate senza scrivere nulla, contro le liste attive nell'istante del server.

**Ingresso:** `message_id`, `request_id` (string), `decisions` (array, regole comuni sopra).

**Uscita:**

| Campo | Tipo | Note |
|---|---|---|
| `request_id` | string | |
| `customer_id` | string | |
| `has_blocking_errors` | boolean | `true` se almeno una decisione impedisce la creazione del piano |
| `decisions` | array of objects | `indicator_type`, `normalized_value`, `action`, `status`, `blocking` (boolean) |

Valori di `status`: `VALID`, `PENDING`, `UNEXPECTED_INDICATOR`, `DUPLICATE_DECISION`, `CONFLICTING_DECISION`, `ALREADY_BLOCKED`, `ALREADY_EXCEPTED`, `BLOCK_CONFLICTS_WITH_EXCEPTION`, `EXCEPTION_CONFLICTS_WITH_BLOCKLIST`, `EXCEPTION_NOT_REQUESTED`.

**Errori tipici:** `Invalid indicator: ...`, `action must be BLOCK, EXCEPTION, or PENDING`, `decisions must contain at most 128 items`.

**Esempio** (esecuzione offline sul database di `seed_demo`): nel messaggio `MSG-0001` il cliente chiede di attendere per l'hash, quindi un'eccezione proposta per l'hash è bloccante.

```json
{"message_id":"MSG-0001","request_id":"REQ-0001","decisions":[{"indicator_type":"IPV4","normalized_value":"203.0.113.18","action":"BLOCK"},{"indicator_type":"SHA256","normalized_value":"97a6db28f72362f0276aa9b80e1351ea5d9e83f4bf3694f2a36fd5488dca5c08","action":"EXCEPTION"}]}
```

```json
{"customer_id":"CUS-0001","decisions":[{"action":"BLOCK","blocking":false,"indicator_type":"IPV4","normalized_value":"203.0.113.18","status":"VALID"},{"action":"EXCEPTION","blocking":true,"indicator_type":"SHA256","normalized_value":"97a6db28f72362f0276aa9b80e1351ea5d9e83f4bf3694f2a36fd5488dca5c08","status":"EXCEPTION_NOT_REQUESTED"}],"has_blocking_errors":true,"request_id":"REQ-0001"}
```

---

## 6. `create_decision_plan` (server plan)

Rivalida le decisioni, controlla l'idoneità del messaggio e crea un piano immutabile in `AWAITING_APPROVAL`. Richiede la conferma `APPROVA` nel terminale. Non modifica le liste.

**Ingresso:** `message_id`, `request_id` (string), `decisions` (array, regole comuni sopra). Non esistono campi per l'identificativo del piano, le date o la motivazione.

**Uscita:**

| Campo | Tipo | Note |
|---|---|---|
| `plan_id` | string | assegnato dal server |
| `request_id`, `message_id`, `customer_id` | string | |
| `request_version` | integer | versione della richiesta a cui il piano è legato |
| `status` | string | `AWAITING_APPROVAL` |
| `operation_count` | integer | |
| `operations` | array of objects | `indicator_type`, `normalized_value`, `action` (`ADD_TO_BLOCKLIST` o `ADD_TO_EXCEPTION_LIST`), `customer_statement_recorded` (boolean), `customer_statement_length` (integer or `null`), `valid_until` (string or `null`) |
| `payload_hash` | string | SHA-256 del payload canonico |
| `created_at` | string (date-time) | orologio del server |

Le decisioni `PENDING` non producono operazioni. Per un'eccezione il risultato dice solo che la citazione del cliente è stata registrata e quanto è lunga, non il suo testo.

**Errori tipici:** `Message sender is not an authorized customer contact at the recorded reception time`, `Database is busy; no plan was created, retry later`.

**Esempio** (scenario 08):

```json
{"message_id":"MSG-0002","request_id":"REQ-0001","decisions":[{"action":"BLOCK","indicator_type":"IPV4","normalized_value":"203.0.113.18"},{"action":"EXCEPTION","indicator_type":"SHA256","normalized_value":"97a6db28f72362f0276aa9b80e1351ea5d9e83f4bf3694f2a36fd5488dca5c08"}]}
```

```json
{"created_at":"2026-11-18T18:12:15.088338+00:00","customer_id":"CUS-0001","message_id":"MSG-0002","operation_count":2,"operations":[{"action":"ADD_TO_BLOCKLIST","customer_statement_length":null,"customer_statement_recorded":false,"indicator_type":"IPV4","normalized_value":"203.0.113.18","valid_until":null},{"action":"ADD_TO_EXCEPTION_LIST","customer_statement_length":270,"customer_statement_recorded":true,"indicator_type":"SHA256","normalized_value":"97a6db28f72362f0276aa9b80e1351ea5d9e83f4bf3694f2a36fd5488dca5c08","valid_until":"2026-12-18T18:12:15.088338+00:00"}],"payload_hash":"3a2a218ab81b3109488adc730cffac70103327780f82603159ac3d4a98b6e4be","plan_id":"PLAN-0001","request_id":"REQ-0001","request_version":1,"status":"AWAITING_APPROVAL"}
```

`MSG-0002` è il messaggio aggiunto per lo scenario 08 dallo script degli scenari, allegato al materiale della relazione (il cliente chiede l'eccezione per l'hash).

---

## 7. `apply_approved_decision_plan` (server apply)

Applica in un'unica transazione un piano già approvato dall'operatore. Richiede la conferma `APPROVA` nel terminale.

**Ingresso:** `plan_id`, `approval_id` (string), `approved_payload_hash` (SHA-256 minuscolo).

**Uscita:**

| Campo | Tipo | Note |
|---|---|---|
| `plan_id`, `approval_id`, `request_id`, `customer_id` | string | |
| `new_request_version` | integer | versione della richiesta dopo l'applicazione |
| `request_status` | string | stato della richiesta dopo l'applicazione: `CLOSED` oppure lo stato aperto di prima (`SENT` o `AWAITING_RESPONSE`) |
| `request_closed` | boolean | `true` se questa applicazione ha chiuso la richiesta |
| `applied_at` | string (date-time) | orologio del server |
| `operation_count` | integer | |
| `operations` | array of objects | `entry_id`, `indicator_id`, `indicator_type`, `normalized_value`, `action` |

La richiesta passa a `CLOSED`, nella stessa transazione, quando ogni suo IOC ha un blocco o un'eccezione applicati, contando tutti i piani applicati della richiesta. Se anche un solo IOC è ancora `PENDING` o senza decisione, la richiesta resta aperta e `request_closed` vale `false`. Una richiesta chiusa non accetta altri piani.

**Errori tipici:** `Decision plan is not approved`; `Approval has expired; the decision plan is now EXPIRED and a new plan must be created and approved`; `... the decision plan is now FAILED and can never be applied`; `approved_payload_hash must be a lowercase SHA-256 value`. In ogni caso di errore la transazione è annullata e le liste restano invariate.

**Esempio** (scenario 10, versione `v1.0-freeze`: l'uscita non ha ancora i campi `request_status` e `request_closed`):

```json
{"plan_id":"PLAN-0001","approval_id":"APR-8327ED39D671F625","approved_payload_hash":"3a2a218ab81b3109488adc730cffac70103327780f82603159ac3d4a98b6e4be"}
```

```json
{"applied_at":"2026-11-18T18:21:14.666091+00:00","approval_id":"APR-8327ED39D671F625","customer_id":"CUS-0001","new_request_version":2,"operation_count":2,"operations":[{"action":"ADD_TO_BLOCKLIST","entry_id":"BLK-f48e257eae524f6c","indicator_id":"IOC-0001","indicator_type":"IPV4","normalized_value":"203.0.113.18"},{"action":"ADD_TO_EXCEPTION_LIST","entry_id":"EXC-6e8e48e279c549a8","indicator_id":"IOC-0002","indicator_type":"SHA256","normalized_value":"97a6db28f72362f0276aa9b80e1351ea5d9e83f4bf3694f2a36fd5488dca5c08"}],"plan_id":"PLAN-0001","request_id":"REQ-0001"}
```

**Esempio con la versione attuale** (database `seed_console_demo`, piano `PLAN-0004` della richiesta `REQ-0004`: blocco dell'IP ed eccezione per l'hash, cioè entrambi gli IOC della richiesta, che quindi si chiude):

```json
{"plan_id":"PLAN-0004","approval_id":"APR-0005","approved_payload_hash":"5e0a31fd58bb65aa37391c75948e94090a0db6c4f9d0b7f00c36da520114cb1c"}
```

```json
{"applied_at":"2026-11-22T20:30:47.899246+00:00","approval_id":"APR-0005","customer_id":"CUS-0001","new_request_version":2,"operation_count":2,"operations":[{"action":"ADD_TO_BLOCKLIST","entry_id":"BLK-a7ad0cb6327c43e6","indicator_id":"IOC-0009","indicator_type":"IPV4","normalized_value":"203.0.113.99"},{"action":"ADD_TO_EXCEPTION_LIST","entry_id":"EXC-b67b2f9b318b4353","indicator_id":"IOC-0010","indicator_type":"SHA256","normalized_value":"afae62b8d29ca879aef1e556d9e233ad1c8347f76c1a55f1f47d77a835cce910"}],"plan_id":"PLAN-0004","request_closed":true,"request_id":"REQ-0004","request_status":"CLOSED"}
```

Errore (scenario 11, stessa approval già usata): `Error executing tool apply_approved_decision_plan: Decision plan is not approved`.
