package main

import (
	"context"
	"os"

	vpruntime "github.com/thelonelyghost/vault-proxy/internal/runtime"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	return vpruntime.Run(context.Background(), args, os.Stdout, os.Stderr)
}
