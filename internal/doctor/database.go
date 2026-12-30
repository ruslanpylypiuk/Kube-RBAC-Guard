package doctor

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"time"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/analyze"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/report"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store"
)

const database = "database"

// Database is a database and what is to be done with it.
type Database struct {
	Target, PasswordFile string
	Cluster              string
	// ClusterUID is the identity of the cluster whose RBAC was read, empty when
	// it is not known.
	ClusterUID string
	Role       store.Role
}

// Check checks that the database can be used, and what it holds of the
// cluster.
func (d Database) Check(ctx context.Context, now time.Time) []Check {
	password := store.PasswordFile(d.PasswordFile)
	missing, login, err := store.MissingGrants(ctx, d.Target, d.Role, password)
	if err != nil { // of a URL, which may hold a password
		return []Check{fail(database, "--db cannot be used: "+err.Error(), "Check the URL, the password, and that the database is reachable from here (docs/deploy.md, Postgres).")}
	}
	if len(missing) > 0 {
		return []Check{fail(database, fmt.Sprintf("the login %s lacks what %s needs", login, d.commands()), "As the owner of the tables: "+strings.Join(missing, "; "))}
	}
	st, err := store.OpenReadOnly(d.Target, password)
	if errors.Is(err, fs.ErrNotExist) {
		return []Check{warn(database, d.Target+" does not exist yet", "collect creates it. If a collector already runs, this is not its --db.")}
	}
	if err != nil {
		return []Check{fail(database, d.Target+" cannot be read: "+err.Error(), "Check that --db is the database collect writes.")}
	}
	defer st.Close()
	clusters, err := st.Clusters(ctx)
	if err != nil {
		return []Check{fail(database, d.Target+" cannot be read: "+err.Error(), "Start a collector once: it creates the tables.")}
	}
	w, err := st.Window(ctx, d.Cluster)
	if err != nil {
		return []Check{fail(database, d.Target+" cannot be read: "+err.Error(), "Start a collector once: it creates the tables.")}
	}
	what := d.Target + " can be read"
	if login != "" {
		what = fmt.Sprintf("the login %s has what %s needs", login, d.commands())
	}
	checks := []Check{pass(database, "%s", what)}

	const window = "recorded usage"
	if w.EventsSeen == 0 {
		fix := "Start collect with --cluster " + d.Cluster + ", and wait until it logs events."
		if len(clusters) > 0 && !slices.Contains(clusters, d.Cluster) {
			fix = "It has clusters " + strings.Join(clusters, ", ") + ": pass --cluster."
		}
		return append(checks, warn(window, fmt.Sprintf("nothing is recorded for cluster %q yet", d.Cluster), fix))
	}
	if d.ClusterUID != "" && w.ClusterUID != "" && d.ClusterUID != w.ClusterUID {
		return append(checks, fail(window, fmt.Sprintf("cluster %q was recorded from another cluster than the one whose RBAC was read: %s is not %s", d.Cluster, w.ClusterUID, d.ClusterUID),
			"Use the kubeconfig context, or the --cluster and --db, of the same cluster: compared with another cluster's log, everything here reads Unused."))
	}
	covered, _, _ := w.Coverage()
	if why := report.NothingCounted(w); why != "" {
		return append(checks, fail(window, upper(why), "Until requests are credited there is nothing to report."))
	}
	if why := report.Uncredited(w); why != "" {
		return append(checks, fail(window, why, "Do not trust Unused until this is solved."))
	}
	if w.End.After(now.Add(skew)) {
		return append(checks, fail(window, fmt.Sprintf("the window ends at %s, in the future, so what is used today looks idle", report.Stamp(w.End)),
			"An event with a wrong time was recorded. Set the clock of the API server's machine, and record into a new database."))
	}
	var why []string
	if ago := now.Sub(w.End); ago > maxLag {
		why = append(why, fmt.Sprintf("The last event is of %s, %s ago, and a report proposes nothing while that is more than 15 minutes.", report.Stamp(w.End), analyze.Short(ago)))
	}
	if s := report.Unseen(w); s != "" {
		why = append(why, s)
	}
	why = append(why, report.DataLoss(w)...)
	held := fmt.Sprintf("%d requests of cluster %q, over %s", w.EventsCounted, d.Cluster, analyze.Short(covered))
	if len(why) > 0 {
		return append(checks, warn(window, held, strings.Join(why, "\n")))
	}
	return append(checks, pass(window, "%s, up to %s ago", held, analyze.Short(max(0, now.Sub(w.End)))))
}

func (d Database) commands() string {
	if d.Role == store.Collects {
		return "collect"
	}
	return "report, check, generate and mcp"
}
