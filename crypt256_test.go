package crypt256

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestVector(t *testing.T) {
	b, err := os.ReadFile("testdata/vector.json")
	if err != nil {
		t.Fatal(err)
	}
	var v map[string]string
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	get := func(k string) []byte {
		p, err := hex.DecodeString(v[k])
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	var out bytes.Buffer
	if err := encrypt(&out, bytes.NewReader(get("plaintext_hex")), get("password_hex"), get("nonce_hex")); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out.Bytes(), get("file_hex")) {
		t.Fatalf("vector differs: %x", out.Bytes())
	}
	var plain bytes.Buffer
	if err := decrypt(&plain, bytes.NewReader(out.Bytes()), int64(out.Len()), get("password_hex")); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(plain.Bytes(), get("plaintext_hex")) {
		t.Fatal("wrong plaintext")
	}
}

func TestStreamBoundaries(t *testing.T) {
	data := make([]byte, BufferSize+37)
	for i := range data {
		data[i] = byte(i)
	}
	a, b := bytes.Clone(data), bytes.Clone(data)
	s1, s2 := stream{pos: 16}, stream{pos: 16}
	s1.apply(a, false)
	for i := 0; i < len(b); {
		end := min(i+13, len(b))
		s2.apply(b[i:end], false)
		i = end
	}
	if !bytes.Equal(a, b) {
		t.Fatal("chunk-dependent ciphertext")
	}
	s3 := stream{pos: 16}
	s3.apply(a, true)
	if !bytes.Equal(a, data) {
		t.Fatal("round trip failed")
	}
}

func TestFiles(t *testing.T) {
	p := []byte("password di prova")
	for _, size := range []int{0, 1, 15, 16, 17, BufferSize + 37, 2*1024*1024 + 1} {
		dir := t.TempDir()
		path := filepath.Join(dir, "test.bin")
		orig := make([]byte, size)
		for i := range orig {
			orig[i] = byte(i * 113)
		}
		write := func(b []byte) {
			t.Helper()
			if err := os.WriteFile(path, b, 0600); err != nil {
				t.Fatal(err)
			}
		}
		read := func() []byte {
			t.Helper()
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			return b
		}
		write(orig)
		if err := TransformFile(path, p, false); err != nil {
			t.Fatal(err)
		}
		cipher := read()
		if len(cipher) != size+Overhead {
			t.Fatal("overhead differs")
		}
		if err := TransformFile(path, p, true); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(read(), orig) {
			t.Fatal("original differs")
		}
		if err := TransformFile(path, p, false); err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(cipher, read()) {
			t.Fatal("nonce reused")
		}
		if err := TransformFile(path, p, false); err == nil {
			t.Fatal("double encryption accepted")
		}
	}
}

func TestRejectionPreservesFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.bin")
	p := []byte("secret")
	if err := os.WriteFile(path, bytes.Repeat([]byte{123}, 100), 0600); err != nil {
		t.Fatal(err)
	}
	if err := TransformFile(path, p, false); err != nil {
		t.Fatal(err)
	}
	valid, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		data     []byte
		password []byte
		want     error
	}{
		{"wrong password", valid, []byte("wrong"), ErrAuthentication},
		{"bad magic", modified(valid, 0), p, ErrFormat},
		{"bad nonce", modified(valid, len(Magic)), p, ErrAuthentication},
		{"bad ciphertext", modified(valid, HeaderSize+1), p, ErrAuthentication},
		{"bad tag", modified(valid, len(valid)-1), p, ErrAuthentication},
		{"truncated", valid[:len(valid)-1], p, ErrAuthentication},
		{"appended", append(bytes.Clone(valid), 0), p, ErrAuthentication},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(path, tc.data, 0600); err != nil {
				t.Fatal(err)
			}
			if err := TransformFile(path, tc.password, true); !errors.Is(err, tc.want) {
				t.Fatalf("got %v want %v", err, tc.want)
			}
			got, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(got, tc.data) {
				t.Fatal("file modified")
			}
			entries, err := os.ReadDir(dir)
			if err != nil || len(entries) != 1 {
				t.Fatal("temporary file left behind")
			}
		})
	}
}
func modified(b []byte, i int) []byte { c := bytes.Clone(b); c[i] ^= 1; return c }

func TestSymlink(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "target")
	if err := os.WriteFile(p, []byte("test"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(d, "link")
	if err := os.Symlink(p, link); err != nil {
		t.Skip(err)
	}
	if err := TransformFile(link, []byte("secret"), false); err == nil {
		t.Fatal("symlink accepted")
	}
}
func BenchmarkStream(b *testing.B) {
	buf := make([]byte, BufferSize)
	s := stream{pos: 16}
	b.SetBytes(int64(len(buf)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s.apply(buf, false)
	}
}
func TestShortWrite(t *testing.T) {
	if !errors.Is(writeAll(shortWriter{}, []byte{1, 2}), io.ErrShortWrite) {
		t.Fatal("short write ignored")
	}
}

type shortWriter struct{}

func (shortWriter) Write(p []byte) (int, error) { return len(p) - 1, nil }
