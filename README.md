# Crypt256 v3

Experimental additive stream cipher with a local Go CLI. Software release: **0.9.1**;
encrypted file format: **v3**.

**Do not use for important or sensitive data: this is neither a standard
cryptographic algorithm nor an audited one.** For real-world use, prefer a
standard authenticated encryption solution such as XChaCha20-Poly1305.

Development and documentation continue in English on `main`. The `italiano`
branch is a frozen historical archive, also marked by the `italiano-final` tag.

## Installation on Linux Mint / Debian

Go 1.25 or later is required (a currently supported, up-to-date version is
recommended). The initial Go module download requires Internet access; the
executable does not use the network.

```sh
go mod download
go test ./...
go build -trimpath -o crypt256-cli ./cmd/crypt256
mkdir -p ~/.local/bin
install -m 755 crypt256-cli ~/.local/bin/crypt256
```

Add `~/.local/bin` to your PATH if it is not already present. A prebuilt Linux
amd64 executable is also included at `bin/crypt256`. You can run it directly
from the project directory; if necessary:

```sh
chmod +x bin/crypt256
./bin/crypt256 --version
sha256sum -c SHA256SUMS
```

Download the Linux amd64 package from the
[0.9.1 release](https://github.com/vroby65/crypt256-v3/releases/tag/v0.9.1).

## Usage

```sh
crypt256 encrypt document.pdf
crypt256 decrypt document.pdf
```

The password is requested without echo (and twice when encrypting). It cannot
be supplied as an argument, environment variable, or pipe: a terminal is required.
The operation replaces the file at the same path without changing its name.
Keep a separate backup. If the password is incorrect, the format is invalid,
or HMAC verification fails, the encrypted file is left unchanged.

The file grows by 72 bytes. PHP v1/v2 versions are incompatible.
The initial signature prevents re-encrypting files that start with the v3 magic
bytes, even if they are not actually encrypted.

## Implementation

- Chained SHA-256: 16 bytes of stream per hash, with a 32-byte state.
- Additive encryption modulo 256 and subtractive decryption modulo 256.
- Random public 32-byte nonce, generated afresh for every encryption.
- Argon2id derivation: 64 MiB, 3 passes, parallelism 1.
- Independent keys for stream initialization and HMAC authentication.
- Final HMAC-SHA256 over the header and encrypted data.
- Streaming processing with 64 KiB buffers, in addition to Argon2id memory.
- A private temporary file in the same directory, synchronized and renamed only
  after completion. On Linux, renaming is atomic within the same filesystem;
  resilience to power failures is not guaranteed (the directory is not synced).
- Symbolic links and non-regular files are rejected. Resulting files have Linux
  permissions 0600; name, new inode ownership, timestamps, ACLs, extended
  attributes, hard links, and other metadata are not preserved.
- Requires exclusive access to the file and a trusted directory; does not protect
  against malicious concurrent changes to paths.
- During decryption, the temporary copy contains unauthenticated plaintext,
  accessible only to its owner; it is not published until HMAC verification
  succeeds. A sudden termination may leave temporary files behind. Deletion
  is not secure erasure (SSDs, snapshots, backups).
- Does not guarantee that all copies of keys in RAM are zeroed.
- Offline attacks against weak passwords remain possible.
- Observing 16 bytes of keystream exposes half the internal state; this does
  not establish 128-bit security.

## Development and verification

```sh
go test -v ./...
go vet ./...
go test -run '^$' -bench BenchmarkStream
```

The interoperability test uses `testdata/vector.json`, independently generated
with Python and libsodium (the same library family used by PHP Sodium). The
Python generator is included for reproducibility; it is not a dependency of the
Go program.

See [FORMAT.md](FORMAT.md) for the exact protocol, including PHP parameters.
A future PHP implementation must pass the same test vector.

For project maintenance instructions, read [agent.md](agent.md).
