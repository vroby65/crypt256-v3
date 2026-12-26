package main

import (
	"bytes"
	"fmt"
	"os"

	"crypt256"
	"golang.org/x/term"
)

func usage() {
	fmt.Fprintln(os.Stderr, "Crypt256 v3 (sperimentale)\nUso: crypt256 encrypt FILE | crypt256 decrypt FILE\nIl file viene sostituito dopo il successo. Mantieni un backup.")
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
		fmt.Println("Crypt256 v3.0.0 (sperimentale)")
		return 0
	}
	if len(args) != 2 || (args[0] != "encrypt" && args[0] != "decrypt") {
		usage()
		return 2
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		fmt.Fprintln(os.Stderr, "È richiesto un terminale interattivo per la password.")
		return 2
	}
	p, err := password("Password: ")
	defer clear(p)
	if err != nil || len(p) == 0 {
		fmt.Fprintln(os.Stderr, "Password non valida o lettura interrotta.")
		return 1
	}
	if args[0] == "encrypt" {
		again, err := password("Ripeti password: ")
		defer clear(again)
		if err != nil || !bytes.Equal(p, again) {
			fmt.Fprintln(os.Stderr, "Le password non coincidono.")
			return 1
		}
	}
	if err := crypt256.TransformFile(args[1], p, args[0] == "decrypt"); err != nil {
		fmt.Fprintln(os.Stderr, "Errore:", err)
		return 1
	}
	fmt.Println("Operazione completata.")
	return 0
}

func main() { os.Exit(run(os.Args[1:])) }
