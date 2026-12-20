package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/analyze"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/report"
)

// defaultPlanFile is where the steps read the YAML from when it goes to
// stdout.
const defaultPlanFile = "plan.yaml"

func runGenerate(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("generate", flag.ContinueOnError)
	in := inputFlags(fs)
	format := fs.String("format", "yaml", "output format: yaml (kubectl applies it; the diff and the steps are comments) or json")
	out := fs.String("out", "", "output file (default stdout; the steps then read the YAML as "+defaultPlanFile+")")
	subject := fs.String("subject", "", "the identity to plan for: ServiceAccount:<namespace>/<name> or User:<name>")
	all := fs.Bool("all", false, "plan for every User and ServiceAccount that holds a permission the plan takes away")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *format != "yaml" && *format != "json" {
		return usageError{"generate", errors.New("--format must be yaml or json")}
	}
	if (*subject == "") == !*all {
		return usageError{"generate", errors.New("pass --subject <identity> or --all")}
	}
	var subjects []rbac.Subject
	if *subject != "" {
		id, err := rbac.ParseSubject(*subject)
		if err != nil {
			return usageError{"generate", fmt.Errorf("--subject: %w", err)}
		}
		subjects = []rbac.Subject{id}
	}
	l, err := in.load(ctx, "generate")
	if err != nil {
		return err
	}
	plans := analyze.Generate(l.snap, l.usage, l.window, analyze.Options{Exceptions: l.exceptions, Hold: l.hold}, subjects)
	if *subject != "" && plans[0].Skipped != "" {
		return fmt.Errorf("generate: %s: no plan: %s", plans[0].Subject, plans[0].Skipped)
	}
	if *all {
		plans = takingAway(plans)
	}

	file := defaultPlanFile
	if *out != "" && *format == "yaml" {
		file = *out
	}
	ps := report.BuildPlans(l.window, plans, file)
	w, done, err := output(*out, stdout)
	if err != nil {
		return err
	}
	defer done()
	if *format == "json" {
		return report.WritePlansJSON(w, ps)
	}
	return report.WritePlansYAML(w, ps)
}

// takingAway keeps the plans that take a permission away, and those with
// none that say why.
func takingAway(plans []rbac.Plan) []rbac.Plan {
	var out []rbac.Plan
	for _, p := range plans {
		if p.Skipped != "" || len(p.Dropped)+len(p.Narrowed) > 0 {
			out = append(out, p)
		}
	}
	return out
}
