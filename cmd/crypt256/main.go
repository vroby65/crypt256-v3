package main

import (
	"bytes"
	"fmt"
	"os"

	"crypt256"
	"golang.org/x/term"
)

func usage() {
	fmt.Fprintln(os.Stderr, "Crypt256 0.9.1 (experimental; file format v3)\nUsage: crypt256 encrypt FILE | crypt256 decrypt FILE\nThe file is replaced after successful processing. Keep a backup.")
}

func password(prompt string) ([]byte, error) {
	fmt.Fprint(os.Stderr, prompt)
	p, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	return p, err
}

func run(args []string) int {
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h") {
		usage()
		return 0
	}
	if len(args) == 1 && args[0] == "--version" {
		fmt.Println("Crypt256 0.9.1 (experimental; file format v3)")
		return 0
	}
	if len(args) != 2 || (args[0] != "encrypt" && args[0] != "decrypt") {
		usage()
		return 2
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		fmt.Fprintln(os.Stderr, "An interactive terminal is required for password entry.")
		return 2
	}
	p, err := password("Password: ")
	defer clear(p)
	if err != nil || len(p) == 0 {
		fmt.Fprintln(os.Stderr, "Invalid password or input interrupted.")
		return 1
	}
	if args[0] == "encrypt" {
		again, err := password("Repeat password: ")
		defer clear(again)
		if err != nil || !bytes.Equal(p, again) {
			fmt.Fprintln(os.Stderr, "Passwords do not match.")
			return 1
		}
	}
	if err := crypt256.TransformFile(args[1], p, args[0] == "decrypt"); err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		return 1
	}
	fmt.Println("Operation completed.")
	return 0
}

func main() { os.Exit(run(os.Args[1:])) }
