// Command kuberbacguard records which RBAC permissions each subject uses,
// from the API server audit log, and reports granted-but-unused ones.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"
)

const usage = `usage: kuberbacguard <command> [flags]

commands:
  demo      report on a built-in sample cluster, or show it in the web UI with --serve
  doctor    check that the cluster, the audit log, its policy and the database are ready, and explain what is not
  collect   read the audit log and record which permissions each subject used
  report    compare recorded usage with the cluster's RBAC
  check     replay recorded usage against changed RBAC manifests, to fail a pull request that would break a workload
  generate  least-privilege roles and bindings for an identity, and the steps to move it to them
  serve     serve the web UI and its API
  mcp       answer an AI assistant's questions about the report, over stdin and stdout (MCP)
  copy      copy one cluster's usage, window, cursors, exceptions, RBAC history and ServiceAccount creations to another database
  version   print the version

Run "kuberbacguard <command> -h" for the flags of a command.
`

// version is set at build time: -ldflags "-X main.version=1.2.3".
var version string

func buildVersion() string {
	if version != "" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" {
		return bi.Main.Version
	}
	return "(devel)"
}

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
	case "demo":
		err = runDemo(ctx, os.Args[2:], os.Stdout)
	case "doctor":
		err = runDoctor(ctx, os.Args[2:], os.Stdout)
	case "collect":
		err = runCollect(ctx, os.Args[2:])
	case "report":
		err = runReport(ctx, os.Args[2:], os.Stdout)
	case "check":
		err = runCheck(ctx, os.Args[2:], os.Stdin, os.Stdout)
	case "generate":
		err = runGenerate(ctx, os.Args[2:], os.Stdout)
	case "serve":
		err = runServe(ctx, os.Args[2:])
	case "mcp":
		err = runMCP(ctx, os.Args[2:])
	case "copy":
		err = runCopy(ctx, os.Args[2:])
	case "version", "-version", "--version":
		fmt.Println("kuberbacguard", buildVersion())
		return 0
	case "-h", "--help", "help":
		fmt.Print(usage)
		return 0
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", os.Args[1], usage)
		return 2
	}
	var (
		ue usageError
		na noAnswer
	)
	switch {
	case errors.Is(err, flag.ErrHelp):
		return 0
	case errors.As(err, &ue):
		fmt.Fprintf(os.Stderr, "kuberbacguard %s: %v\nrun 'kuberbacguard %s -h' for the flags\n", ue.cmd, ue.err, ue.cmd)
		return 2
	case err != nil:
		log.Print(err)
		if errors.As(err, &na) {
			return 2
		}
		return 1
	}
	return 0
}

// usageError is a mistake on the command line: wrong flags or arguments.
type usageError struct {
	cmd string
	err error
}

func (e usageError) Error() string { return e.cmd + ": " + e.err.Error() }

// parseFlags parses args, prints the flags to stdout for -h, and rejects
// arguments that are not flags: flag parsing stops at the first of them,
// so any flag after it would be dropped without a word.
func parseFlags(fs *flag.FlagSet, args []string) error {
	fs.SetOutput(io.Discard)
	err := fs.Parse(args)
	switch {
	case errors.Is(err, flag.ErrHelp):
		fmt.Printf("usage: kuberbacguard %s [flags]\n\nflags:\n", fs.Name())
		fs.SetOutput(os.Stdout)
		fs.PrintDefaults()
		return err
	case err != nil:
		return usageError{fs.Name(), err}
	case fs.NArg() > 0:
		return usageError{fs.Name(), fmt.Errorf("unexpected argument %q; every option is a flag", fs.Arg(0))}
	}
	return nil
}
