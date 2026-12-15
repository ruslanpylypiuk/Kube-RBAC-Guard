// Command kuberbacguard records which RBAC permissions each subject uses,
// from the API server audit log, and reports granted-but-unused ones.
package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
)

const usage = `usage: kuberbacguard <command> [flags]

commands:
  collect   read the audit log and record which permissions each subject used
  report    compare recorded usage with the live RBAC snapshot
  serve     serve the web UI and its API

Run "kuberbacguard <command> -h" for the flags of a command.
`

func main() {
	log.SetFlags(log.LstdFlags | log.LUTC)
	log.SetPrefix("kuberbacguard: ")
	os.Exit(run())
}

// run returns the exit code, so its deferred calls finish before os.Exit.
func run() int {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var err error
	switch os.Args[1] {
	case "collect":
		err = runCollect(ctx, os.Args[2:])
	case "report":
		err = runReport(ctx, os.Args[2:], os.Stdout)
	case "serve":
		err = runServe(ctx, os.Args[2:])
	case "-h", "--help", "help":
		fmt.Print(usage)
		return 0
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", os.Args[1], usage)
		return 2
	}
	if err != nil {
		log.Print(err)
		return 1
	}
	return 0
}
