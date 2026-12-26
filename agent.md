# Crypt256 maintenance guide

## Purpose and scope

Crypt256 is an experimental Go command-line file encryption tool. Linux is the
documented runtime; Go 1.22 or later is required. Keep user-facing text,
documentation, and new comments in English. The historical `italiano` branch is
archived: make ongoing changes on `main` and do not update the Italian branch.

The software release version and the encrypted file format version are separate.
Read `FORMAT.md` before touching any code that affects stored bytes. Keep the
experimental status and existing limitations visible in documentation.

## Project map

- `cmd/crypt256/main.go`: command parsing, terminal-only password prompts, exit
  codes, help, and software version.
- `cmd/crypt256/main_test.go`: CLI output, software version, exit codes, and
  rejection of password input without a terminal.
- `crypt256.go`: format constants, stream processing, authentication, and safe
  replacement of regular files through a private temporary file.
- `crypt256_test.go`: interoperability, buffer boundaries, file round trips,
  rejection without file replacement, symlink rejection, and short writes.
- `go.mod`, `go.sum`: Go version and dependencies; no runtime configuration file.
- `testdata/vector.json`: fixed interoperability fixture.
- `testdata/generate_vector.py`: independent fixture generator using Python and
  system libsodium; neither is a runtime dependency of the Go CLI.
- `README.md`, `FORMAT.md`: installation, usage, limitations, and binary protocol.
- `bin/crypt256`, `SHA256SUMS`: prebuilt Linux amd64 executable and its checksum.

## Runtime invariants

Passwords are read from an interactive terminal without echo and confirmed for
encryption. Do not add password arguments, environment variables, or piped input.
Operations replace the original path only after successful processing. Decryption
stages unverified plaintext privately and publishes it only after authentication.
Preserve symlink rejection, regular-file checks, private temporary files, and
original-file preservation on errors. Keep protocol constants, derivation
parameters, and domain-separation strings synchronized with `FORMAT.md` and the
independent interoperability fixture. Never change the fixture merely to make a
failing test pass.

## Verification

Run from the repository root:

```sh
go test ./...
go vet ./...
go build -trimpath -o crypt256-cli ./cmd/crypt256
./crypt256-cli --help
./crypt256-cli --version
```

For terminal interactions, use a disposable file and a test password. Encrypt it,
confirm the password prompt, decrypt it, and compare the recovered bytes with a
separate original. Verify a wrong password preserves the encrypted file. Never
use valuable files for manual checks.

When intentionally regenerating the fixture with system libsodium available:

```sh
python3 testdata/generate_vector.py
git diff --exit-code -- testdata/vector.json
```

## Release checks

Rebuild the bundled executable after source changes:

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o bin/crypt256 ./cmd/crypt256
sha256sum bin/crypt256 > SHA256SUMS
sha256sum -c SHA256SUMS
./bin/crypt256 --version
git diff --check
```

Release archives include the executable, README, format specification, and
checksum manifest. Verify the archive after extraction before publishing it.
Check that the release tag identifies the tested commit, that the CLI software
version matches the release, and that the Italian archive remains unchanged.
Update this guide when paths, workflows, supported environments, invariants, or
verification commands change; update user documentation alongside visible changes.
