# Specifica binaria Crypt256 v3.0

Formato sperimentale, non compatibile con le versioni precedenti.
Tutte le stringhe sono sequenze di byte: niente conversione esadecimale
o Base64 nel file. Gli offset sono a partire da zero.

| Offset | Lunghezza | Contenuto |
|---:|---:|---|
| 0 | 8 | Magic ASCII C256v3 seguito da CR LF (hex 4332353676330d0a) |
| 8 | 32 | Nonce casuale |
| 40 | N | Dati cifrati |
| 40+N | 32 | HMAC-SHA256 binario |

Dimensione totale N+72, anche per un file vuoto.

## Derivazione

P = byte della password esattamente come inserita dall'utente, senza
normalizzazione Unicode o terminatore NUL aggiunto.
Per la CLI usare preferibilmente un terminale UTF-8. Password vuota vietata.

R = nonce da 32 byte generato da un CSPRNG. In PHP: random_bytes(32).
Salt = R[0:16], cioè i primi 16 byte.

M = Argon2id(P, Salt, time=3, memory=65536 KiB, parallelism=1,
             output=32 byte, versione Argon2 0x13).

Per PHP Sodium (Alg Argon2id13):
```php
$master = sodium_crypto_pwhash(32, $password, substr($nonce, 0, 16),
    3, 64 * 1024 * 1024, SODIUM_CRYPTO_PWHASH_ALG_ARGON2ID13);
$state = hash_hmac('sha256', "Crypt256-v3:stream\x00" . $nonce, $master, true);
$auth  = hash_hmac('sha256', "Crypt256-v3:auth\x00" . $nonce, $master, true);
```

I due HMAC di derivazione usano M come chiave, due distinti prefissi ASCII
terminati con esattamente un byte 0x00, seguiti dal nonce intero.
Il valore binario state iniziale è S0.

## Flusso

Per ogni blocco di al massimo 16 byte, a partire dal primo:

1. S = SHA256(S), con input e output binari di 32 byte.
2. K = primi 16 byte di S (indici 0..15).
3. Per ogni byte j del blocco, C[j] = (P[j] + K[j]) mod 256.
4. In decifratura, P[j] = (C[j] + 256 - K[j]) mod 256.

L'ultimo blocco può essere parziale; nessun padding.
Conservare posizione nel flusso se il buffer I/O taglia un blocco.
La metà restante di S non viene utilizzata direttamente nella cifratura
ma l'intero stato alimenta l'hash successivo.

PHP: hash('sha256', $state, true) restituisce lo stato binario,
ord($state[$j]) restituisce il byte; chr(...) riconverte in byte.

## Autenticazione

Tag = HMAC-SHA256(key=auth, message=magic || R || ciphertext), 32 byte.
Inclusi tutti i 40 byte dell'intestazione. Il tag stesso è escluso.
Usare confronto a tempo costante (Go hmac.Equal, PHP hash_equals).
Non pubblicare o sostituire il file con il testo decifrato se la verifica
fallisce. Respingerne anche uno troppo corto o con magic sconosciuto.

## Vettore di interoperabilità

testdata/vector.json contiene password, nonce, testo originale e intero
file cifrato in esadecimale. Il nonce fisso è esclusivamente a uso test.
Il file atteso è prodotto indipendentemente da Python + libsodium.
Una futura implementazione PHP deve ottenere byte per byte lo stesso file
e decifrarlo correttamente. Per cifrature reali usare sempre nonce casuali.
