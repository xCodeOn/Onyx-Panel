// guardprobe checks unauthenticated route denials on a disposable loopback instance.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"github.com/xCodeOn/Onyx-Panel/next/test/contract"
	"os"
)

func main() {
	origin := flag.String("origin", "http://127.0.0.1:8080", "Disposable loopback HTTP server; never use production")
	panel := flag.String("panel", "/probe", "Panel path prefix")
	flag.Parse()
	manifest, err := contract.Load()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	results, err := contract.GuardProbes(context.Background(), *origin, *panel, manifest)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(results); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	failed := 0
	for _, p := range results {
		if !p.Passed {
			failed++
		}
	}
	fmt.Fprintf(os.Stderr, "Unauthenticated guard probes: %d passed, %d failed (not feature parity)\n", len(results)-failed, failed)
	if failed != 0 {
		os.Exit(1)
	}
}
