"""Italian messages for errors shown to the user by consoles and CLIs.

Internal exceptions, tool texts for the model and audit events stay in
English. Where one of them reaches a person (a page of a console, the
terminal of a CLI) it goes through ``user_message``:

* a known internal message is translated, with its details;
* a message already written in Italian (the services of the simulator
  and of request creation raise Italian messages) is kept as it is;
* anything else becomes a generic Italian message: an unknown English
  text never reaches the user as it is.
"""

import re
from collections.abc import Callable

_TOOL_PREFIX = re.compile(r"^Error executing tool [\w-]+: ")
# An accented letter or a common Italian word standing alone: "non" in
# "non-standard" or "il" in "file" does not count.
_ITALIAN_HINT = re.compile(
    r"[àèéìòù]|(?<![\w-])(?:il|lo|la|le|gli|non|della|delle|del|dei|deve|"
    r"per|con|una|un|nel|nella|sono|usare|riprovare|impossibile|indicato|"
    r"indicata|inesistente)(?![\w-])",
    re.IGNORECASE,
)

GENERIC_MESSAGE = (
    "Operazione non riuscita per un errore interno: nessuna modifica è "
    "stata fatta. I dettagli tecnici sono nel registro di audit."
)

_Template = str | Callable[[re.Match[str]], str]

_STATUS_LABELS = {
    "CREATED": "creata, non ancora inviata",
    "SENT": "inviata",
    "AWAITING_RESPONSE": "in attesa di risposta",
    "CLOSED": "chiusa",
    "RECEIVED": "ricevuto",
    "PROCESSED": "già elaborato",
}


_FIELD_LABELS = {
    "Plan ID": "ID del piano",
    "Approval ID": "ID dell'approvazione",
    "Operator ID": "ID dell'operatore",
    "Message ID": "ID del messaggio",
    "Request ID": "ID della richiesta",
    "plan_id": "ID del piano",
    "approval_id": "ID dell'approvazione",
    "message_id": "ID del messaggio",
    "request_id": "ID della richiesta",
}


def _field(match: re.Match[str]) -> str:
    value = match.group("field")
    return _FIELD_LABELS.get(value, value)


def _status(match: re.Match[str]) -> str:
    value = match.group("status")
    return _STATUS_LABELS.get(value, value)


# (pattern matched on the whole message, Italian text). Named groups are
# copied into the text with str.format; a callable builds the text.
_TRANSLATIONS: tuple[tuple[str, _Template], ...] = (
    # --- simulated mailbox -------------------------------------------------
    (
        r"(?P<path>\w+/[\w.-]+) already exists and is never overwritten",
        ("Nella casella simulata esiste già il file {path}: i messaggi non "
        "vengono mai sovrascritti."),
    ),
    (
        r"Mail folder is not a directory",
        ("La cartella della posta indicata con --mail-dir è un file, non "
        "una cartella."),
    ),
    (
        (r"Mail folder (?P<folder>\w+) is not a plain directory inside the "
        r"mailbox"),
        ("La cartella {folder} della casella simulata non è una cartella "
        "normale (collegamento o junction): non viene usata."),
    ),
    (
        r"Mail folder (?P<folder>\w+) is not available",
        "La cartella {folder} della casella simulata non è disponibile.",
    ),
    (
        r"Mailbox folder belongs to another database",
        ("La casella della posta trovata non appartiene a questo database "
        "dimostrativo: non viene usata. Indicare un'altra cartella con "
        "--mail-dir oppure il database a cui appartiene."),
    ),
    (
        r"Mail root is the mailbox of a database",
        ("La cartella indicata con --mail-dir è già la casella di un "
        "database: indicare la cartella radice che la contiene."),
    ),
    (
        r"Mailbox folder of the database is not a plain directory",
        ("La casella della posta del database non è una cartella normale "
        "(collegamento o junction): non viene usata."),
    ),
    (
        r"Mailbox owner file cannot be (?:read|written)",
        ("Impossibile leggere o scrivere il file che lega la casella della "
        "posta al database."),
    ),
    (
        r"Invalid server-generated file name",
        "Nome di file non valido per la casella simulata.",
    ),
    (
        r"Message exceeds the mailbox size limit",
        ("Il messaggio supera la dimensione massima della casella simulata "
        "(1 MiB)."),
    ),
    (
        r"Cannot write (?P<path>.+)",
        "Impossibile scrivere {path} nella casella simulata.",
    ),
    (
        r"Refusing to remove a file outside the mailbox",
        "Un file fuori dalla casella simulata non viene mai rimosso.",
    ),
    (r"Unknown message", "Messaggio non trovato nella casella simulata."),
    (
        (r"Header value must be non-empty text|Header values may not contain "
        r"line breaks or control characters"),
        ("Un campo dell'intestazione dell'email è vuoto oppure contiene a "
        "capo o caratteri di controllo."),
    ),
    (
        r"Message lacks From, To or Subject",
        "Il messaggio non ha mittente, destinatario o oggetto.",
    ),
    (
        r"Message must have exactly one sender",
        "Il messaggio deve avere un solo mittente.",
    ),
    (
        r"Message has no plain-text body",
        "Il messaggio non ha un testo semplice leggibile.",
    ),
    (r"Message cannot be parsed", "Il messaggio non è leggibile."),
    (
        r"Message cannot be composed safely",
        ("Il messaggio non può essere composto in modo sicuro: controllare "
        "mittente, destinatario e testo."),
    ),
    # --- message registration -----------------------------------------------
    (
        r"Subject exceeds (?P<n>\d+) characters",
        "L'oggetto del messaggio supera {n} caratteri.",
    ),
    (
        r"Message exceeds the (?P<n>\d+)-byte limit",
        "Il messaggio supera il limite di {n} byte.",
    ),
    (
        r"Message already registered as (?P<id>\S+)",
        "Un messaggio identico è già registrato come {id}.",
    ),
    (
        r"Sender email address is invalid|Email .+",
        "L'indirizzo email del mittente non è valido.",
    ),
    # --- requests, messages, plans ----------------------------------------
    (
        r"Validation request does not exist: (?P<id>.+)",
        "La richiesta {id} non esiste.",
    ),
    (r"Validation request no longer exists", "La richiesta non esiste più."),
    (
        r"Validation request is not open for decisions: (?P<status>\w+)",
        lambda match: (
            "La richiesta non accetta più decisioni: è "
            f"{_status(match)}."
        ),
    ),
    (
        r"Validation request version has changed(?:; the plan is stale)?",
        ("La richiesta è cambiata dopo la creazione del piano: il piano non "
        "è più valido."),
    ),
    (
        (r"Validation request (?P<id>\S+) cannot move from (?P<current>\w+) "
        r"to (?P<target>\w+)"),
        ("La richiesta {id} non può passare dallo stato {current} allo stato "
        "{target}."),
    ),
    (
        r"Received message does not exist: (?P<id>.+)",
        "Il messaggio {id} non esiste.",
    ),
    (r"Received message no longer exists", "Il messaggio non esiste più."),
    (
        (r"Received message does not belong to (?:the )?(?:validation request|"
        r"decision plan request)"),
        "Il messaggio non appartiene alla richiesta indicata.",
    ),
    (
        r"Received message has already been processed: (?P<status>\w+)",
        "Il messaggio è già stato elaborato da un piano applicato.",
    ),
    (
        r"Received message is not linked to a validation request",
        "Il messaggio non è collegato a una richiesta.",
    ),
    (
        (r"Message sender is not an authorized customer contact at the "
        r"recorded reception time"),
        ("Il mittente del messaggio non era un contatto autorizzato del "
        "cliente al momento della ricezione."),
    ),
    (
        (r"Decision refers to an indicator not cited in the received "
        r"message: (?P<type>\w+) (?P<value>\S+)"),
        "Il messaggio del cliente non cita l'indicatore {type} {value}.",
    ),
    (
        r"Decision validation contains blocking errors",
        "Le decisioni non superano la validazione: nessun piano creato.",
    ),
    (
        r"Decision plan contains no effective operations",
        "Il piano non conterrebbe alcuna operazione: nessun piano creato.",
    ),
    (
        r"Decision plan does not exist: (?P<id>.+)",
        "Il piano {id} non esiste.",
    ),
    (r"Decision plan is not approved", "Il piano non è approvato."),
    (
        r"Decision plan is not awaiting approval",
        "Il piano non è in attesa di approvazione.",
    ),
    (
        (r"Decision plan payload integrity check failed|Decision plan payload "
        r"hash does not match(?: approval)?|Approved payload hash does not "
        r"match decision plan|Approval payload hash does not match"),
        ("Il contenuto del piano non corrisponde all'hash approvato: il "
        "piano non viene usato."),
    ),
    (
        r"Decision plan already has an approval decision",
        "Per questo piano esiste già una decisione.",
    ),
    (
        (r"Decision plan uses the previous format with a model-written "
        r"reason; it cannot be applied and must be recreated"),
        ("Il piano è in formato precedente (motivazione scritta dal "
        "modello): non può essere applicato, va ricreato."),
    ),
    (
        (r"Customer statement does not (?:come from the plan message|match "
        r"the received message)"),
        ("La motivazione registrata nel piano non coincide con il messaggio "
        "del cliente: il piano non viene applicato."),
    ),
    (
        (r"Indicator is already in active blocklist|Indicator is present in "
        r"active blocklist"),
        "L'indicatore è già in blocklist.",
    ),
    (
        r"Indicator (?:has an|already has an) active exception",
        "L'indicatore ha già un'eccezione attiva.",
    ),
    (
        r"Exception expiration is not in the future",
        "La scadenza dell'eccezione è già passata.",
    ),
    (r"Approval does not exist: (?P<id>.+)", "L'approvazione {id} non esiste."),
    (
        r"Approval already exists: (?P<id>.+)",
        "L'approvazione {id} esiste già.",
    ),
    (
        r"Approval does not belong to decision plan",
        "L'approvazione indicata non riguarda questo piano.",
    ),
    (r"Approval was denied", "Il piano è stato negato dall'operatore."),
    (r"Approval was already used", "L'approvazione è già stata usata."),
    (r"Approval has expired", "L'approvazione è scaduta."),
    (r"Approval is not granted", "L'approvazione non è stata concessa."),
    (
        r"Approval decision must be exactly APPROVA or NEGA",
        "La decisione va scritta esattamente APPROVA oppure NEGA.",
    ),
    (
        r"Approval input was not provided",
        "Nessuna decisione inserita: il piano resta in attesa.",
    ),
    (
        (r"the decision plan is now EXPIRED and a new plan must be created "
        r"and approved"),
        ("il piano è ora scaduto (EXPIRED): va creato e approvato un nuovo "
        "piano."),
    ),
    (
        r"the decision plan is now FAILED and can never be applied",
        "il piano è ora fallito (FAILED) e non potrà mai essere applicato.",
    ),
    (
        (r"Database is busy; (?:no plan was created|the plan was not "
        r"applied|no decision was recorded), retry later"),
        "Il database è occupato: nessuna modifica è stata fatta, riprovare.",
    ),
    (
        (r"Decision plan conflicts with a database constraint and was not "
        r"applied"),
        ("Il piano è in conflitto con lo stato delle liste: non è stato "
        "applicato."),
    ),
    (
        (r"No free plan ID could be assigned; no plan was created, retry "
        r"later"),
        "Nessun ID libero per il piano: nessun piano creato, riprovare.",
    ),
    (
        r"Tool execution denied by the human operator",
        "Operazione negata dall'operatore.",
    ),
    (
        (r"(?P<field>[\w ]+) must use uppercase letters, digits and hyphens, "
        r"at most 20 characters"),
        lambda match: (
            f"{_field(match)}: usare lettere maiuscole, cifre e trattini, "
            "al massimo 20 caratteri."
        ),
    ),
    (
        (r"(?P<field>[\w ]+) must be printable text of at most (?P<n>\d+) "
        r"characters"),
        lambda match: (
            f"{_field(match)}: testo stampabile di al massimo "
            f"{match.group('n')} caratteri."
        ),
    ),
    (
        r"(?P<field>[\w ]+) cannot be blank",
        lambda match: f"{_field(match)}: valore mancante.",
    ),
    (
        (r"Existing demo .+|Demo seed found a partial existing data set: .+|"
        r"Legacy demo customer was not found"),
        ("Il database contiene già dati dimostrativi diversi da quelli "
        "attesi: usare un database nuovo."),
    ),
    (r"Payload hash must be a lowercase SHA-256 value",
     "L'hash del piano deve essere un valore SHA-256 in minuscolo."),
    # --- accounts -----------------------------------------------------------
    (
        r"Account already exists: (?P<id>.+)",
        "L'account {id} esiste già.",
    ),
    (
        r"Account does not exist: (?P<id>.+)",
        "L'account {id} non esiste.",
    ),
    (
        (r"User ID must use uppercase letters, digits and hyphens, at most 20 "
        r"characters"),
        ("ID utente: usare lettere maiuscole, cifre e trattini, al massimo 20 "
        "caratteri."),
    ),
    (r"Role must be ANALYST or OPERATOR", "Il ruolo deve essere ANALYST o OPERATOR."),
    (
        (r"Display name must be (?P<low>\d+) to (?P<high>\d+) printable "
        r"characters on one line, with at least one letter"),
        ("Nome non valido: da {low} a {high} caratteri su una riga, con "
        "almeno una lettera, senza caratteri di controllo o invisibili."),
    ),
    # --- files, settings, configuration -------------------------------------
    (
        (r"Database (?:file )?path (?:cannot be blank|must use .+)|Database "
        r"file must use .+"),
        "Il database deve essere un file .db, .sqlite o .sqlite3.",
    ),
    (
        r"Database schema is incomplete: missing tables (?P<tables>[\w, ]+)",
        ("Il database non è pronto: mancano le tabelle {tables}. Il server "
        "di lettura non crea tabelle: crearle prima con setup, con i comandi "
        "di seed o avviando un componente che scrive (agente, server di "
        "pianificazione o di applicazione)."),
    ),
    (
        r"Database file does not exist",
        "Il file del database indicato con --database non esiste.",
    ),
    (
        (r"Database uses the WAL journal mode, which a read-only component "
        r"cannot open without creating files next to it"),
        ("Il database è in modalità WAL (un file -wal di scrittura accanto al "
        "database): aprendolo in sola lettura SQLite creerebbe i file -wal e "
        "-shm, quindi il componente non parte. Il progetto non usa questa "
        "modalità: riportare il database a quella predefinita con PRAGMA "
        "journal_mode=DELETE (da un client SQLite con permesso di scrittura, "
        "a componenti fermi) e riavviare."),
    ),
    (
        (r"Database file already exists: (?P<path>.+?)\. The console demo is "
        r"created only in a new file: choose another path"),
        ("Il file {path} esiste già: il database dimostrativo si crea solo in "
        "un file nuovo, indicare un altro percorso."),
    ),
    (
        (r"The database already contains data: the console demo can only be "
        r"created in a new database file"),
        ("Il database contiene già dati: il database dimostrativo si crea "
        "solo in un file nuovo."),
    ),
    (
        r"Log directory does not exist",
        "La cartella dei log indicata con --log-dir non esiste.",
    ),
    (
        r"The console listens only on 127\.0\.0\.1",
        "La console accetta solo l'indirizzo 127.0.0.1 (--host).",
    ),
    (
        r"Console port must be between 1024 and 65535",
        "La porta deve essere compresa tra 1024 e 65535.",
    ),
    (
        r"Audit log must use \.jsonl or \.ndjson",
        "Il file di audit deve avere estensione .jsonl o .ndjson.",
    ),
    (
        r"Audit event could not be written",
        ("Impossibile scrivere nel file di audit: nessuna modifica è stata "
        "fatta."),
    ),
    (
        r"Required environment variable is missing: (?P<name>\w+)",
        ("Configurazione del modello mancante nel terminale ({name}): vedere "
        "il README."),
    ),
    (
        r"Environment variable contains surrounding whitespace: (?P<name>\w+)",
        ("La configurazione del modello nel terminale ({name}) contiene spazi "
        "all'inizio o alla fine."),
    ),
    (
        r"Model ID must be printable, at most 200 characters",
        ("L'ID del modello indicato con --qwen-model o --ministral-model deve "
        "essere testo stampabile di al massimo 200 caratteri."),
    ),
    (
        r"Model endpoint must use a loopback hostname",
        "L'indirizzo del modello deve essere locale (127.0.0.1 o localhost).",
    ),
    (
        r"Model base URL must .+",
        ("L'indirizzo del modello non è valido: usare http://127.0.0.1:porta "
        "senza credenziali né parametri."),
    ),
    (
        r"Local model endpoint is unavailable",
        ("Il modello locale non risponde: verificare che Unsloth Studio sia "
        "avviato."),
    ),
    (
        r"Model request exceeded its timeout",
        "Il modello non ha risposto entro il tempo massimo.",
    ),
    (
        r"Model endpoint returned HTTP (?P<code>\d+)",
        "Il modello locale ha risposto con un errore HTTP {code}.",
    ),
)

_COMPILED = tuple(
    (re.compile(pattern), template) for pattern, template in _TRANSLATIONS
)


def user_message(error: BaseException | str) -> str:
    """Return the Italian text to show for an error or a tool error text."""
    text = _TOOL_PREFIX.sub("", str(error).strip())

    if not text:
        return GENERIC_MESSAGE

    parts = [_translate_part(part) for part in text.split("; ")]

    if any(part is None for part in parts):
        whole = _translate_part(text)
        return whole if whole is not None else GENERIC_MESSAGE

    translated = [part for part in parts if part is not None]

    return "; ".join(
        [part.removesuffix(".") for part in translated[:-1]] + translated[-1:]
    )


def _translate_part(text: str) -> str | None:
    """Translate one sentence, keep Italian text, or return None."""
    for pattern, template in _COMPILED:
        match = pattern.fullmatch(text)

        if match is None:
            continue

        if callable(template):
            return template(match)

        return template.format(**match.groupdict())

    if _ITALIAN_HINT.search(text):
        return text

    return None
