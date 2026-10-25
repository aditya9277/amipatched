// Command amipatched: am I patched? See README.md.
package main

import (
	"os"

	"github.com/amipatched/amipatched/internal/cli"
)

func main() {
	os.Exit(cli.Main(os.Args[1:], os.Stdout, os.Stderr))
}
