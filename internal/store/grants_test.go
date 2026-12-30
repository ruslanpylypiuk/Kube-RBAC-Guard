package store

import (
	"net/url"
	"slices"
	"testing"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

// Each login of the deployment guide has what MissingGrants asks for, and each
// grant taken away is named by the statement that gives it back.
func TestMissingGrantsOfTheDeploymentGuide(t *testing.T) {
	g := newGuideDB(t)
	ctx := t.Context()
	want := func(when, login string, role Role, want ...string) {
		t.Helper()
		got, as, err := MissingGrants(ctx, g.url(url.User(login)), role, PasswordFile(g.opts.passwordFile))
		if err != nil || as != login || !slices.Equal(got, want) {
			t.Errorf("%s, %s: missing %q as %q, %v; want %q", when, login, got, as, err, want)
		}
	}
	want("an empty database", g.owner, Collects)

	s := g.open(openPostgres, g.owner)
	if err := s.Flush(ctx, nil, rbac.Window{Cluster: "kind", ClusterUID: "u"}, rbac.Cursor{}); err != nil {
		t.Fatal(err)
	}
	g.run(g.db, guideSQL(t, "### A login for each component")...)
	want("as the guide says", g.owner, Collects)
	want("as the guide says", g.owner, Reads)
	want("as the guide says", g.report, Reads)
	want("as the guide says", g.ui, Reads)
	want("as the guide says", g.collector, Collects)

	want("a reader that is to collect", g.report, Collects,
		"GRANT CREATE ON SCHEMA public TO "+g.report,
		"GRANT SELECT, INSERT, UPDATE ON usage, windows, cursors, snapshots, history, births TO "+g.report,
		"GRANT SELECT, INSERT ON meta TO "+g.report)
	want("a collector that is to report", g.collector, Reads, "GRANT SELECT ON exceptions TO "+g.collector)

	g.run(g.db, `REVOKE SELECT ON history FROM krg_report`, `REVOKE UPDATE ON births, windows FROM krg_collector`)
	want("a grant taken away", g.report, Reads, "GRANT SELECT ON history TO "+g.report)
	want("a grant taken away", g.collector, Collects, "GRANT SELECT, INSERT, UPDATE ON windows, births TO "+g.collector)
	g.run(g.db, `GRANT UPDATE ON births, windows TO krg_collector`, `DROP TABLE births`, `ALTER TABLE usage DROP COLUMN common_groups`)
	want("a database of an older version", g.collector, Collects,
		"start a collector of this version once with the login that owns the tables, which creates births, the column usage.common_groups, then grant "+g.collector+" their use")
	want("a database of an older version", g.owner, Collects)
	want("a database of an older version", g.report, Reads, "GRANT SELECT ON history TO "+g.report)

	g.run(g.db, `REVOKE USAGE ON SCHEMA public FROM krg_ui`)
	want("no use of the schema", g.ui, Reads, "GRANT USAGE ON SCHEMA public TO "+g.ui)

	if got, _, err := MissingGrants(ctx, "rbac.db", Collects); err != nil || got != nil {
		t.Errorf("a SQLite file: %q, %v", got, err)
	}
}
