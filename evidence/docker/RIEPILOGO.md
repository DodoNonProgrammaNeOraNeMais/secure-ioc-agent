# Evidenze Docker

Versione: commit `c52ca18`, raccolta del 23 novembre 2026. Percorsi locali, nomi dell'utente e del computer e indirizzi privati sono sostituiti da segnaposto.

## Windows (Docker Desktop)

| File | Contenuto | Esito |
|---|---|---|
| `00-ambiente.txt` | commit, versioni di Docker, build | OK |
| `01-test-container.txt` | test nel container: 1327 passed, 32 skipped | OK |
| `02-setup.txt` | setup senza terminale rifiutato, setup interattivo, account con nome | OK (*) |
| `03-avvio.txt` | gateway e tre console avviati, log senza errori | OK |
| `04-porte.txt` | porte 8801-8803 solo su 127.0.0.1 | OK |
| `05-http.txt` | 61 controlli HTTP su intestazioni, cookie, CSRF, Host e Origin | OK |
| `06-isolamento.txt` | utenti non root, nessuna capability, sola lettura, server MCP senza rete | OK |
| `07-ciclo/` | richiesta, risposta, piano, approvazione in console, applicazione, richiesta chiusa | OK (*) |
| `08-persistenza.txt` | dati presenti dopo down e up, riavvio del gateway | OK |
| `09-arresto.txt` | nessun container residuo | OK |

(*) Un controllo cerca una frase nella trascrizione del terminale, che in Windows PowerShell 5.1 non registra l'output dei container: il rifiuto del secondo setup e la riga "richiesta REQ-0007 chiusa" si vedono negli screenshot `02-setup-terminale.png` e `07-06-agente-applicazione.png`. Gli altri controlli, compresi quelli sul database e sugli audit, sono OK.

## Linux (Docker Engine 29.10, Ubuntu 24.04 in WSL)

Prova del 22 novembre 2026 con `compose.linux.yaml` e un modello simulato su `127.0.0.1:8888`: setup, avvio, porte solo locali, 61 controlli HTTP, simulatore che raggiunge il modello attraverso il socket, nessun modello raggiunto senza il file Linux, persistenza, isolamento e arresto. Tutti i controlli superati.

## Verifica

`SHA256SUMS.txt` copre tutti i file della cartella; si controlla con il comando del README.
