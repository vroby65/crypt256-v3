# Crypt256 v3

> Ramo italiano concluso e conservato come archivio. Lo sviluppo prosegue in
> inglese sul ramo `main`. Il tag `italiano-final` identifica questa versione.

Cifrario additivo a flusso sperimentale, CLI locale in Go.
**Non utilizzare per dati importanti o sensibili: non è un algoritmo
crittografico standard né sottoposto ad audit.** Per impieghi reali preferire
una soluzione a cifratura autenticata standard, ad esempio XChaCha20-Poly1305.

## Installazione su Linux Mint / Debian

Serve Go 1.22 o successivo (consigliata una versione supportata e aggiornata).
Il download iniziale dei moduli Go richiede accesso a Internet; l'eseguibile
non utilizza la rete.

```sh
go mod download
go test ./...
go build -trimpath -o crypt256-cli ./cmd/crypt256
mkdir -p ~/.local/bin
install -m 755 crypt256-cli ~/.local/bin/crypt256
```

Aggiungere ~/.local/bin al PATH se non presente. Nel pacchetto è incluso anche
un eseguibile Linux amd64 già compilato, in bin/crypt256. Può essere eseguito
direttamente dalla directory del progetto; se necessario:
```sh
chmod +x bin/crypt256
./bin/crypt256 --version
```

## Utilizzo

```sh
crypt256 encrypt documento.pdf
crypt256 decrypt documento.pdf
```

La password è richiesta senza eco (e due volte in cifratura). Non può essere
inserita come argomento, variabile d'ambiente o pipe: serve un terminale.
L'operazione sostituisce il file sullo stesso percorso, senza cambiare nome.
Mantenere una copia di backup separata. In caso di password errata, formato
non valido o HMAC errato, il file cifrato viene lasciato invariato.

Il file cresce di 72 byte. Le versioni PHP v1/v2 non sono compatibili.
La firma iniziale impedisce di cifrare nuovamente file che iniziano
con il magic di v3 (anche se non sono realmente cifrati).

## Implementazione

- SHA-256 concatenato: 16 byte di flusso per hash, stato da 32 byte.
- Cifratura additiva modulo 256 e decifratura sottrattiva modulo 256.
- Nonce pubblico casuale di 32 byte, nuovo per ogni cifratura.
- Derivazione Argon2id: 64 MiB, 3 passaggi, parallelismo 1.
- Chiavi indipendenti per inizializzazione del flusso e autenticazione HMAC.
- HMAC-SHA256 finale su intestazione e dati cifrati.
- Elaborazione progressiva in buffer da 64 KiB, oltre alla memoria Argon2id.
- File temporaneo privato nella stessa directory, sincronizzato e rinominato
  solo dopo il completamento. Su Linux il rename è atomico sullo stesso
  filesystem; non è promessa la resistenza a guasti di alimentazione
  (la directory non viene sincronizzata).
- Rifiuto dei link simbolici e dei file non regolari. I file risultanti
  hanno permessi 0600 su Linux; nome, proprietario del nuovo inode, timestamp,
  ACL, xattr, hard link e altri metadati non vengono preservati.
- Richiede accesso esclusivo al file e a una directory affidabile; non
  protegge da cambiamenti concorrenti malevoli ai percorsi.
- In decifratura la copia temporanea contiene testo in chiaro non ancora
  autenticato, accessibile solo al proprietario; non viene pubblicata
  fino alla verifica HMAC. Un arresto improvviso può lasciare temporanei.
  La cancellazione non equivale a cancellazione sicura (SSD, snapshot, backup).
- Non garantisce l'azzeramento di tutte le copie delle chiavi in RAM.
- Un attacco offline a password deboli rimane possibile.
- Osservare 16 byte del keystream espone metà dello stato interno; questo
  non dimostra una sicurezza di 128 bit.

## Sviluppo e verifica

```sh
go test -v ./...
go vet ./...
go test -run '^$' -bench BenchmarkStream
```

Il test di interoperabilità usa testdata/vector.json, prodotto
indipendentemente tramite Python e libsodium (la stessa famiglia di librerie
usata da PHP Sodium). Il generatore Python è incluso per riprodurlo;
non è una dipendenza del programma Go.

Vedi FORMAT.md per il protocollo esatto, inclusi i parametri PHP.
La futura implementazione PHP deve superare il medesimo vettore.
