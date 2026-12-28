package main

import (
	"io"
	"os"
	"strings"
	"testing"
)

func TestEnglishCLI(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		code int
		want string
	}{
		{"help", []string{"--help"}, 0, "Usage: crypt256 encrypt FILE | crypt256 decrypt FILE"},
		{"short help", []string{"-h"}, 0, "Keep a backup."},
		{"version", []string{"--version"}, 0, "Crypt256 0.9.1 (experimental; file format v3)\n"},
		{"invalid arguments", nil, 2, "Usage:"},
		{"terminal required", []string{"encrypt", "unused"}, 2, "An interactive terminal is required for password entry.\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input, err := os.Open(os.DevNull)
			if err != nil {
				t.Fatal(err)
			}
			defer input.Close()
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			defer w.Close()
			stdin, stdout, stderr := os.Stdin, os.Stdout, os.Stderr
			defer func() { os.Stdin, os.Stdout, os.Stderr = stdin, stdout, stderr }()
			os.Stdin, os.Stdout, os.Stderr = input, w, w
			code := run(tc.args)
			w.Close()
			out, err := io.ReadAll(r)
			if err != nil {
				t.Fatal(err)
			}
			if code != tc.code || !strings.Contains(string(out), tc.want) {
				t.Fatalf("exit %d, output %q; want exit %d containing %q", code, out, tc.code, tc.want)
			}
		})
	}
}
