// Package crypt256 implements an experimental additive stream cipher.
// It is not a substitute for an audited AEAD such as XChaCha20-Poly1305.
package crypt256

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/crypto/argon2"
)

const (
	Magic      = "C256v3\r\n"
	NonceSize  = 32
	TagSize    = 32
	HeaderSize = len(Magic) + NonceSize
	Overhead   = HeaderSize + TagSize
	BufferSize = 64 * 1024
)

var ErrAuthentication = errors.New("password errata o file cifrato alterato")
var ErrFormat = errors.New("formato Crypt256 v3 non valido")

func mac(key, msg []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(msg)
	return h.Sum(nil)
}

func derive(password, nonce []byte) (state [32]byte, auth []byte) {
	master := argon2.IDKey(password, nonce[:16], 3, 64*1024, 1, 32)
	defer clear(master)
	copy(state[:], mac(master, append([]byte("Crypt256-v3:stream\x00"), nonce...)))
	auth = mac(master, append([]byte("Crypt256-v3:auth\x00"), nonce...))
	return
}

// stream keeps all 32 bytes of state private; only the first 16 are used.
type stream struct {
	state [32]byte
	pos   int
}

func (s *stream) apply(b []byte, decrypt bool) {
	for i := range b {
		if s.pos == 16 {
			s.state = sha256.Sum256(s.state[:])
			s.pos = 0
		}
		if decrypt {
			b[i] -= s.state[s.pos] // unsigned byte arithmetic modulo 256
		} else {
			b[i] += s.state[s.pos]
		}
		s.pos++
	}
}

func writeAll(w io.Writer, p []byte) error {
	n, err := w.Write(p)
	if err == nil && n != len(p) {
		return io.ErrShortWrite
	}
	return err
}

func encrypt(w io.Writer, r io.Reader, password []byte, nonce []byte) error {
	if len(nonce) != NonceSize || len(password) == 0 {
		return errors.New("nonce o password non validi")
	}
	state, key := derive(password, nonce)
	defer clear(key)
	s := stream{state: state, pos: 16}
	defer clear(s.state[:])
	defer clear(state[:])
	h := hmac.New(sha256.New, key)
	out := io.MultiWriter(w, h)
	header := append([]byte(Magic), nonce...)
	if err := writeAll(out, header); err != nil {
		return err
	}
	buf := make([]byte, BufferSize)
	defer clear(buf)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			s.apply(buf[:n], false)
			if e := writeAll(out, buf[:n]); e != nil {
				return e
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
	}
	return writeAll(w, h.Sum(nil))
}

// decrypt writes tentative plaintext to w. It MUST be a private staging
// destination that is discarded on any error, never a public output stream.
func decrypt(w io.Writer, r io.Reader, size int64, password []byte) error {
	if size < int64(Overhead) {
		return ErrFormat
	}
	if len(password) == 0 {
		return errors.New("password vuota")
	}
	header := make([]byte, HeaderSize)
	if _, err := io.ReadFull(r, header); err != nil {
		return err
	}
	if string(header[:len(Magic)]) != Magic {
		return ErrFormat
	}
	state, key := derive(password, header[len(Magic):])
	defer clear(key)
	s := stream{state: state, pos: 16}
	defer clear(s.state[:])
	defer clear(state[:])
	h := hmac.New(sha256.New, key)
	h.Write(header)
	left := size - int64(Overhead)
	buf := make([]byte, BufferSize)
	defer clear(buf)
	for left > 0 {
		n := len(buf)
		if int64(n) > left {
			n = int(left)
		}
		if _, err := io.ReadFull(r, buf[:n]); err != nil {
			return err
		}
		h.Write(buf[:n])
		s.apply(buf[:n], true)
		if err := writeAll(w, buf[:n]); err != nil {
			return err
		}
		left -= int64(n)
	}
	tag := make([]byte, TagSize)
	if _, err := io.ReadFull(r, tag); err != nil {
		return err
	}
	if !hmac.Equal(tag, h.Sum(nil)) {
		return ErrAuthentication
	}
	var extra [1]byte
	if n, err := io.ReadFull(r, extra[:]); n != 0 || err != io.EOF {
		return errors.New("dimensione del file cambiata durante la lettura")
	}
	return nil
}

// TransformFile replaces a regular file only after successful processing.
// It requires exclusive access to the path while running; no other writer
// or process should rename it. Staging files and results use mode 0600.
func TransformFile(path string, password []byte, decoding bool) error {
	if len(password) == 0 {
		return errors.New("password vuota")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("serve un file regolare, non un link")
	}
	in, err := os.Open(path)
	if err != nil {
		return err
	}
	defer in.Close()
	opened, err := in.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(info, opened) {
		return errors.New("file cambiato prima della lettura")
	}
	// Avoid accidentally encrypting an already encrypted v3 file.
	if !decoding {
		var prefix [len(Magic)]byte
		n, err := io.ReadFull(in, prefix[:])
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			return err
		}
		if n == len(Magic) && string(prefix[:]) == Magic {
			return errors.New("il file sembra già cifrato con Crypt256 v3")
		}
		if _, err = in.Seek(0, io.SeekStart); err != nil {
			return err
		}
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".crypt256-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	if decoding {
		err = decrypt(tmp, in, opened.Size(), password)
	} else {
		nonce := make([]byte, NonceSize)
		if _, err = rand.Read(nonce); err == nil {
			err = encrypt(tmp, in, password, nonce)
		}
	}
	if err != nil {
		return err
	}
	if err = tmp.Sync(); err != nil {
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	current, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !os.SameFile(opened, current) || opened.Size() != current.Size() ||
		!opened.ModTime().Equal(current.ModTime()) {
		return fmt.Errorf("file modificato durante l'elaborazione")
	}
	if err = in.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
