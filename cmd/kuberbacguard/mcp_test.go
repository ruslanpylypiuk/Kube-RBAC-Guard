package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"k8s.io/client-go/kubernetes"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/auth"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/kube"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/mcpserver"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac/rbactest"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/report"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/ui"
)

// assistant is a client of kuberbacguard mcp, as an AI assistant is one.
type assistant struct {
	t *testing.T
	*mcp.ClientSession
}

// askMCP connects a client to the server of args.
func askMCP(t *testing.T, args ...string) assistant {
	t.Helper()
	srv, err := newMCP(args)
	if err != nil {
		t.Fatal(err)
	}
	here, there := mcp.NewInMemoryTransports()
	if _, err := srv.Connect(context.Background(), there, nil); err != nil {
		t.Fatal(err)
	}
	return connect(t, here)
}

func connect(t *testing.T, transport mcp.Transport) assistant {
	t.Helper()
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil).Connect(context.Background(), transport, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cs.Close() })
	return assistant{t, cs}
}

type args map[string]any

// try calls a tool and returns its JSON, or its error, and its words.
func (a assistant) try(tool string, in args) (body, text string, err error) {
	a.t.Helper()
	res, err := a.CallTool(context.Background(), &mcp.CallToolParams{Name: tool, Arguments: in})
	if err != nil {
		a.t.Fatalf("%s: %v", tool, err)
	}
	words := res.Content[0].(*mcp.TextContent).Text
	if res.IsError {
		return "", "", errors.New(words)
	}
	structured, err := json.Marshal(res.StructuredContent)
	if err != nil {
		a.t.Fatal(err)
	}
	body = res.Content[1].(*mcp.TextContent).Text
	if !reflect.DeepEqual(decode[any](a.t, string(structured)), decode[any](a.t, body)) {
		a.t.Errorf("%s: the structured answer is not the text one", tool)
	}
	return body, words, nil
}

func ask[T any](a assistant, tool string, in args) T {
	a.t.Helper()
	body, _, err := a.try(tool, in)
	if err != nil {
		a.t.Fatalf("%s %v: %v", tool, in, err)
	}
	return decode[T](a.t, body)
}

func decode[T any](t *testing.T, body string) (v T) {
	t.Helper()
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		t.Fatalf("%v in %s", err, body)
	}
	return v
}

// asJSON makes two values comparable as a client sees them.
func asJSON(t *testing.T, v any) any {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return decode[any](t, string(b))
}

func same(t *testing.T, what string, got, want any) {
	t.Helper()
	if g, w := asJSON(t, got), asJSON(t, want); !reflect.DeepEqual(g, w) {
		t.Errorf("%s:\n got %v\nwant %v", what, g, w)
	}
}

type mcpPage struct {
	mcpserver.Page
	mcpserver.Head
	Subjects []mcpserver.SubjectSummary
	Grants   json.RawMessage
}

type summaries struct{ Clusters []mcpserver.Summary }

// explained walks explain_subject in pages of three permissions and puts the
// subject's part of the report together again.
func (a assistant) explained(cluster, subject string) (sr report.SubjectReport, uses map[rbac.GrantRef][]rbac.Observed) {
	a.t.Helper()
	uses = map[rbac.GrantRef][]rbac.Observed{}
	for offset := 0; ; {
		page := ask[mcpPage](a, "explain_subject", args{"cluster": cluster, "subject": subject, "limit": 3, "offset": offset})
		for _, g := range decode[[]mcpserver.GrantDetail](a.t, string(page.Grants)) {
			ref := rbac.GrantRef{Binding: g.Binding, Role: g.Role, RuleIndex: g.RuleIndex}
			uses[ref] = g.Observed
			if n := len(sr.Bindings); n == 0 || sr.Bindings[n-1].Binding != g.Binding {
				sr.Bindings = append(sr.Bindings, report.BindingReport{Binding: g.Binding, Role: g.Role, Managed: g.Managed})
			}
			b := &sr.Bindings[len(sr.Bindings)-1]
			if n := len(b.Rules); n > 0 && b.Rules[n-1].RuleIndex == g.RuleIndex {
				b.Rules[n-1].Permissions = append(b.Rules[n-1].Permissions, g.Permissions...)
				continue
			}
			b.Rules = append(b.Rules, g.RuleReport)
		}
		if page.NextOffset == 0 {
			return sr, uses
		}
		offset = page.NextOffset
	}
}

// dangers walks the dangerous tool and returns the rows of each list.
func (a assistant) dangers(cluster string) map[string][]rbac.RiskRow {
	a.t.Helper()
	out := map[string][]rbac.RiskRow{}
	last := rbac.Critical
	for offset := 0; ; {
		page := ask[mcpPage](a, "dangerous", args{"cluster": cluster, "limit": 2, "offset": offset})
		for _, d := range decode[[]mcpserver.Danger](a.t, string(page.Grants)) {
			if d.Level > last {
				a.t.Errorf("%s comes after %s", d.Level, last)
			}
			last = d.Level
			out[d.List] = append(out[d.List], d.RiskRow)
		}
		if page.NextOffset == 0 {
			return out
		}
		offset = page.NextOffset
	}
}

// Every tool answers with what report and generate write for the same flags:
// the same verdicts with their reasons, counts, dangers, warnings,
// exceptions and YAML.
func TestMCPAnswersAsTheReport(t *testing.T) {
	stored := filepath.Join(t.TempDir(), "stored.db")
	seedStored(t, stored, time.Now(), time.Now())
	lagging := filepath.Join(t.TempDir(), "lagging.db")
	seedStored(t, lagging, time.Now().Add(-time.Hour), time.Now())
	t.Setenv("KUBECONFIG", filepath.Join(t.TempDir(), "none"))
	for name, flags := range map[string][]string{
		"snapshot file":  {"--db", seedFixture(t), "--cluster", "fixture", "--snapshot-file", fixtureSnapshot},
		"system shown":   {"--db", seedFixture(t), "--cluster", "fixture", "--snapshot-file", fixtureSnapshot, "--include-system"},
		"no exceptions":  {"--db", seedFixture(t), "--cluster", "fixture", "--snapshot-file", fixtureSnapshot, "--ignore-exceptions"},
		"stored RBAC":    {"--db", stored, "--cluster", "fixture", "--rbac", "stored"},
		"a lagging log":  {"--db", lagging, "--cluster", "fixture", "--rbac", "stored"},
		"every cluster":  {"--db", stored, "--all-clusters"},
		"every, lagging": {"--db", lagging, "--all-clusters"},
	} {
		t.Run(name, func(t *testing.T) { sameAsReport(t, flags) })
	}
}

func TestMCPAnswersAsTheReportFromPostgres(t *testing.T) {
	eachStore(t, func(t *testing.T, db string) {
		t.Setenv("KUBECONFIG", filepath.Join(t.TempDir(), "none"))
		seedStored(t, db, time.Now(), time.Now())
		sameAsReport(t, []string{"--db", db, "--all-clusters"})
	})
}

func sameAsReport(t *testing.T, flags []string) {
	reportFlags := flags
	if i := slices.Index(flags, "--all-clusters"); i >= 0 {
		reportFlags = append(slices.Concat(flags[:i], flags[i+1:]), "--cluster", "fixture", "--rbac", "stored")
	}
	var out bytes.Buffer
	if err := runReport(context.Background(), append([]string{"--format", "json"}, reportFlags...), &out); err != nil {
		t.Fatal(err)
	}
	r := decode[report.Report](t, out.String())
	a := askMCP(t, flags...)

	s := ask[summaries](a, "summary", nil).Clusters[0]
	held := slices.ContainsFunc(flags, func(f string) bool { return strings.HasSuffix(f, "lagging.db") })
	grants := map[string]int{"Used": r.Summary.Used, "Unobservable": r.Summary.Unobservable, "Excepted": r.Summary.Excepted}
	if !held {
		grants["Unused"], grants["Redundant"] = r.Summary.Unused, r.Summary.Redundant
	}
	same(t, "grants", s.Grants, grants)
	same(t, "warnings", append(append([]string{}, s.Held...), s.Warnings...), append([]string{}, r.Warnings...))
	same(t, "confidence", s.Confidence, r.Confidence)
	if held != (len(s.Held) > 0) || held != (s.Removal == nil) {
		t.Fatalf("held %q with removal candidates %+v", s.Held, s.Removal)
	}
	if !held && (s.Removal.UnusedGrants != r.Summary.Unused || s.Removal.RemovableBindings != len(r.RemovableBindings) || r.Summary.Unused == 0 || len(r.RemovableBindings) == 0) {
		t.Errorf("removal candidates %+v, the report has %d unused grants and %d bindings", s.Removal, r.Summary.Unused, len(r.RemovableBindings))
	}

	rows := a.dangers("fixture")
	for list, want := range map[string][]rbac.RiskRow{"remove": r.Risks.Remove, "narrow": r.Risks.Narrow, "review": r.Risks.Review, "kept": r.Risks.Kept} {
		same(t, list, append([]rbac.RiskRow{}, rows[list]...), want)
		levels := map[string]int{}
		for _, row := range want {
			levels[row.Level.String()]++
		}
		if _, listed := s.Dangerous[list]; held && (list == "remove" || list == "narrow") {
			if listed {
				t.Errorf("a held summary counts dangers to %s", list)
			}
			continue
		}
		same(t, list+" in the summary", s.Dangerous[list], levels)
	}

	var found []mcpserver.SubjectSummary
	for offset, more := 0, true; more; {
		page := ask[mcpPage](a, "find_subject", args{"cluster": "fixture", "limit": 2, "offset": offset})
		found, offset, more = append(found, page.Subjects...), page.NextOffset, page.NextOffset > 0
	}
	if len(found) != len(r.Subjects) || len(found) < 3 {
		t.Fatalf("find_subject lists %d subjects, the report %d", len(found), len(r.Subjects))
	}
	for i, want := range r.Subjects {
		id := want.Subject.String()
		if found[i].Subject != id || found[i].Bindings != len(want.Bindings) {
			t.Errorf("find_subject has %+v, the report %s with %d bindings", found[i], id, len(want.Bindings))
		}
		got, uses := a.explained("fixture", id)
		same(t, id, got.Bindings, want.Bindings)
		for _, b := range want.Bindings {
			for _, rule := range b.Rules {
				var n int64
				for _, o := range uses[rbac.GrantRef{Binding: b.Binding, Role: b.Role, RuleIndex: rule.RuleIndex}] {
					if n += o.Count; o.LastSeen.IsZero() {
						t.Errorf("%s used %s %s at no time", id, o.Verb, o.Resource)
					}
				}
				if n != rule.MatchedCount {
					t.Errorf("%s: %s rule %d was used %d times, observed says %d", id, b.Role, rule.RuleIndex, rule.MatchedCount, n)
				}
			}
		}
		if want.Subject.Kind == rbac.KindGroup {
			continue
		}
		var yaml bytes.Buffer
		wantErr := runGenerate(context.Background(), append([]string{"--subject", id}, slices.DeleteFunc(slices.Clone(reportFlags), func(f string) bool { return f == "--include-system" })...), &yaml)
		body, _, err := a.try("suggest_role", args{"cluster": "fixture", "subject": id})
		if wantErr != nil {
			if err == nil || "generate: "+err.Error() != wantErr.Error() {
				t.Errorf("suggest_role %s: %v, generate says %v", id, err, wantErr)
			}
			continue
		}
		if err != nil {
			t.Errorf("suggest_role %s: %v", id, err)
			continue
		}
		role := decode[struct {
			YAML       string
			Confidence []string
		}](t, body)
		if role.YAML != yaml.String() {
			t.Errorf("suggest_role %s writes\n%s\ngenerate\n%s", id, role.YAML, yaml.String())
		}
		same(t, "confidence of the role", role.Confidence, r.Confidence)
	}

	if !slices.Contains(flags, "--ignore-exceptions") {
		same(t, "exceptions", ask[struct{ Exceptions []rbac.Exception }](a, "list_exceptions", nil).Exceptions, append([]rbac.Exception{}, r.Exceptions...))
	}
}

// A dangerous permission in use is in no list of the report, but whoever asks
// who can read Secrets has to hear of it.
func TestMCPListsDangersInUse(t *testing.T) {
	a := askMCP(t, "--db", fixtureDB(t), "--cluster", "fixture", "--snapshot-file", fixtureSnapshot)
	want := map[string]bool{}
	for _, f := range ask[mcpPage](a, "find_subject", nil).Subjects {
		sr, _ := a.explained("", f.Subject)
		for _, b := range sr.Bindings {
			for _, r := range b.Rules {
				for _, p := range r.Permissions {
					if p.Verdict == rbac.Used && p.Risk.ID != "" && (!b.Managed.Binding || !b.Managed.Role) {
						want[fmt.Sprint(f.Subject, b.Binding, r.RuleIndex, p.Verb, p.Resource)] = true
					}
				}
			}
		}
	}
	got := map[string]bool{}
	for _, row := range a.dangers("")["used"] {
		for _, p := range row.Permissions {
			got[fmt.Sprint(row.Subject.String(), row.Binding, row.RuleIndex, p.Verb, p.Resource)] = true
		}
	}
	if len(want) == 0 || !maps.Equal(got, want) {
		t.Errorf("dangers in use %v, want %v", got, want)
	}
}

// With a log that ends a day before RBAC was read, every answer says that the
// cluster is held, and none counts or names anything to remove.
func TestMCPHeldClusterProposesNothing(t *testing.T) {
	snapshot := lagSnapshot(t)
	now = func() time.Time { return fixtureEnd.Add(24 * time.Hour) }
	loadSnapshot = func(context.Context, kubernetes.Interface) (rbac.Snapshot, error) {
		return kube.ReadSnapshotFile(snapshot)
	}
	t.Cleanup(func() { now, loadSnapshot = time.Now, kube.LoadSnapshot })
	a := askMCP(t, "--db", fixtureDB(t), "--cluster", "fixture", "--kubeconfig", writeFile(t, "kubeconfig", fakeKubeconfig))

	for tool, in := range map[string]args{"summary": nil, "find_subject": nil, "dangerous": nil, "explain_subject": {"subject": "ServiceAccount:demo/excess"}} {
		body, words, err := a.try(tool, in)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(words, "HELD") || !strings.Contains(words, lagWhy) || !strings.Contains(body, `"held":["`+lagWhy) {
			t.Errorf("%s does not say it is held: %s\n%s", tool, words, body)
		}
		for _, no := range []string{"Unused\"", "removalCandidates", "Redundant\"", `"list":"remove"`, `"list":"narrow"`, `"remove":`, `"narrow":`, "suggestion"} {
			if strings.Contains(body, no) {
				t.Errorf("%s of a held cluster has %s: %s", tool, no, body)
			}
		}
	}
	configmaps := ask[mcpPage](a, "explain_subject", args{"subject": "ServiceAccount:demo/excess", "verdict": "Unobservable"})
	if !strings.Contains(string(configmaps.Grants), `"resource":"configmaps","verdict":"Unobservable","count":0,"reason":"`+lagWhy) {
		t.Errorf("list configmaps lacks its verdict and reason: %s", configmaps.Grants)
	}
	if _, _, err := a.try("suggest_role", args{"subject": "ServiceAccount:demo/excess"}); err == nil || !strings.Contains(err.Error(), "no plan: "+lagWhy) {
		t.Errorf("suggest_role: %v", err)
	}
	clusters := ask[struct{ Clusters []mcpserver.Cluster }](a, "list_clusters", nil).Clusters
	if len(clusters) != 1 || !slices.Equal(clusters[0].Held, []string{lagWhy}) || *clusters[0].AuditLagSeconds != 24*3600 || clusters[0].RBAC != "live" {
		t.Errorf("list_clusters: %+v", clusters)
	}
}

// addCluster gives db another cluster with the fixture's window, and RBAC
// read at readAt unless that is zero.
func addCluster(t *testing.T, db, name string, readAt time.Time) {
	t.Helper()
	w, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	end := time.Now()
	if err := w.Flush(context.Background(), nil, rbactest.Heard(rbac.Window{Cluster: name, ClusterUID: "uid-" + name, Start: end.Add(-time.Hour), End: end, EventsSeen: 1, EventsCounted: 1}),
		rbac.Cursor{Source: "webhook"}); err != nil {
		t.Fatal(err)
	}
	if readAt.IsZero() {
		return
	}
	snap, err := kube.ReadSnapshotFile(fixtureSnapshot)
	if err != nil {
		t.Fatal(err)
	}
	storeRBAC(t, w, store.Snapshot{Cluster: name, RBAC: snap}, "uid-"+name, readAt)
}

// One server answers for every cluster of a database. A cluster with old RBAC
// or none says why it has no report, and the others still answer.
func TestMCPEveryCluster(t *testing.T) {
	eachStore(t, func(t *testing.T, db string) {
		seedStored(t, db, time.Now(), time.Now())
		addCluster(t, db, "bare", time.Time{})
		addCluster(t, db, "stale", time.Now().Add(-5*time.Hour))
		a := askMCP(t, "--db", db, "--all-clusters")
		why := map[string]string{"bare": `the database holds no stored RBAC of cluster "bare": run its collector with --publish-snapshot`,
			"stale": `the stored RBAC of cluster "stale" was last read from the API at`}
		if !store.IsPostgres(db) {
			why["bare"] = db + strings.TrimPrefix(why["bare"], "the database")
		}
		listed := map[string][]string{}
		for _, c := range ask[struct{ Clusters []mcpserver.Cluster }](a, "list_clusters", nil).Clusters {
			listed[c.Name] = c.Held
		}
		got := map[string]mcpserver.Summary{}
		for _, s := range ask[summaries](a, "summary", nil).Clusters {
			got[s.Cluster] = s
		}
		if len(listed) != 3 || len(got) != 3 || listed["fixture"] != nil || got["fixture"].Unavailable != "" || got["fixture"].Removal == nil {
			t.Fatalf("clusters %v, summaries %+v", listed, got)
		}
		for name, want := range why {
			if s := got[name]; !strings.Contains(s.Unavailable, want) || s.Removal != nil || s.Grants != nil {
				t.Errorf("summary of %s: %+v, want %q and no counts", name, s, want)
			}
			if len(listed[name]) == 0 || !strings.Contains(listed[name][0], want) {
				t.Errorf("list_clusters says of %s %q, want %q", name, listed[name], want)
			}
			if _, _, err := a.try("explain_subject", args{"cluster": name, "subject": "ServiceAccount:demo/excess"}); err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("explain_subject in %s: %v, want %q", name, err, want)
			}
		}
		if page := ask[struct {
			mcpserver.Page
			summaries
		}](a, "summary", args{"limit": 1, "offset": 1}); page.Total != 3 || page.NextOffset != 2 || len(page.Clusters) != 1 || page.Clusters[0].Cluster != "fixture" {
			t.Errorf("the second summary: %+v", page)
		}
		for in, want := range map[string]string{"": `cluster is required: one of "bare", "fixture", "stale"`, "nope": `no cluster "nope" in the database: it has "bare"`} {
			if _, _, err := a.try("find_subject", args{"cluster": in}); err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("cluster %q: %v, want %q", in, err, want)
			}
		}
	})
}

// A client is told the name of an audit log file and not its path, which is of
// the collector's host. The report, which its operator runs, has the path.
func TestMCPLeavesOutThePathOfTheLog(t *testing.T) {
	db := filepath.Join(t.TempDir(), "kbg.db")
	seedStored(t, db, time.Now(), time.Now())
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	const lost = "audit-1.log.gz cannot be read after offset 9 (read %saudit-1.log.gz: input/output error)"
	err = errors.Join(st.Flush(t.Context(), nil, rbac.Window{Cluster: "fixture", ClusterUID: "uid-a", EventsSeen: 1, Gaps: []rbac.Gap{
		{From: time.Now().Add(-time.Minute), To: time.Now(), Msg: fmt.Sprintf(lost, "/var/log/kubernetes/")}}}, rbac.Cursor{Source: "webhook"}), st.Close())
	if err != nil {
		t.Fatal(err)
	}
	flags := []string{"--db", db, "--cluster", "fixture", "--rbac", "stored"}
	a := askMCP(t, flags...)
	body, _, err := a.try("list_clusters", nil)
	if err != nil {
		t.Fatal(err)
	}
	got := decode[struct{ Clusters []mcpserver.Cluster }](t, body).Clusters
	if len(got) != 1 || !slices.Equal(got[0].Sources, []string{"file:audit.log"}) || strings.Contains(body, "/var/log") {
		t.Errorf("list_clusters: %s", body)
	}
	if body, _, err := a.try("summary", nil); err != nil || !strings.Contains(body, fmt.Sprintf(lost, "")) || strings.Contains(body, "/var/log") {
		t.Errorf("summary: %s (%v)", body, err)
	}
	out, stderr, code := kbg(t, t.TempDir(), append([]string{"report", "--format", "json"}, flags...)...)
	if code != 0 {
		t.Fatalf("report: exit %d, stderr %q", code, stderr)
	}
	if got := decode[report.Report](t, out).Window; !slices.Equal(got.Sources, []string{"file:/var/log/kubernetes/audit.log"}) || len(got.Gaps) != 1 || got.Gaps[0].Msg != fmt.Sprintf(lost, "/var/log/kubernetes/") {
		t.Errorf("report: sources %q and gaps %+v, want the path", got.Sources, got.Gaps)
	}
}

// What --all-clusters says of a cluster it cannot report on names no flag that
// it refuses, and says how to serve that cluster from its API instead.
func TestMCPEveryClusterSuggestsFlagsThatApply(t *testing.T) {
	db := filepath.Join(t.TempDir(), "kbg.db")
	seedStored(t, db, time.Now(), time.Now())
	addCluster(t, db, "bare", time.Time{})
	w, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	storeRBAC(t, w, store.Snapshot{Cluster: "silent"}, "uid-silent", time.Now())
	a := askMCP(t, "--db", db, "--all-clusters")
	for cluster, want := range map[string]string{
		"bare":   `run its collector with --publish-snapshot, or start mcp with --cluster "bare" in place of --all-clusters to read RBAC from its API`,
		"silent": `no events recorded for cluster "silent" in ` + db,
	} {
		_, _, err := a.try("find_subject", args{"cluster": cluster})
		if err == nil || !strings.HasSuffix(err.Error(), want) {
			t.Errorf("%s: %v, want it to end %q", cluster, err, want)
		}
	}

	if _, err := runStored(t, "report", db, 0, "--cluster", "bare"); err == nil || !strings.HasSuffix(err.Error(), "or pass --rbac live") {
		t.Errorf("report --rbac stored: %v, want it to suggest --rbac live", err)
	}
}

func tools(a assistant) []string {
	a.t.Helper()
	list, err := a.ListTools(context.Background(), nil)
	if err != nil {
		a.t.Fatal(err)
	}
	var out []string
	for _, tool := range list.Tools {
		out = append(out, tool.Name)
		if writes := strings.HasSuffix(tool.Name, "_exception"); tool.Annotations.ReadOnlyHint == writes {
			a.t.Errorf("%s says read-only %t", tool.Name, !writes)
		}
	}
	return out
}

var readTools = []string{"dangerous", "explain_subject", "find_subject", "list_clusters", "list_exceptions", "suggest_role", "summary"}

// Without --allow-writes there is no tool that writes, and calling one by name
// fails.
func TestMCPOnlyReadsByDefault(t *testing.T) {
	db := fixtureDB(t)
	a := askMCP(t, "--db", db, "--cluster", "fixture", "--snapshot-file", fixtureSnapshot)
	if got := tools(a); !slices.Equal(got, readTools) {
		t.Errorf("tools %q, want %q", got, readTools)
	}
	for _, tool := range []string{"add_exception", "remove_exception"} {
		if res, err := a.CallTool(context.Background(), &mcp.CallToolParams{Name: tool, Arguments: keepDelete()}); err == nil {
			t.Errorf("%s answered %+v", tool, res)
		}
	}
	if got := ask[struct{ Exceptions []rbac.Exception }](a, "list_exceptions", nil).Exceptions; len(got) != 0 {
		t.Errorf("exceptions %+v", got)
	}
}

// keepDelete asks to keep demo/excess's unused delete on pods.
func keepDelete() args {
	return args{"subject": "ServiceAccount:demo/excess", "scope": "permission",
		"binding": args{"kind": "RoleBinding", "namespace": "demo", "name": "excess"}, "role": args{"kind": "Role", "namespace": "demo", "name": "excess"},
		"ruleIndex": 0, "verb": "delete", "resource": "pods", "duration": "30d", "reason": "monthly cleanup", "requestedBy": "alice"}
}

func with(in args, more args) args {
	out := maps.Clone(in)
	maps.Copy(out, more)
	return out
}

// With --allow-writes an exception that matches a permission is stored with
// its author and logged, and the next answer has it. Anything else is refused
// and stores nothing.
func TestMCPWritesExceptions(t *testing.T) {
	eachStore(t, func(t *testing.T, db string) {
		var logged syncBuffer
		log.SetOutput(&logged)
		defer log.SetOutput(os.Stderr)
		seedStored(t, db, time.Now(), time.Now())
		a := askMCP(t, "--db", db, "--cluster", "fixture", "--rbac", "stored", "--allow-writes")
		if got := tools(a); !slices.Equal(got, slices.Sorted(slices.Values(append([]string{"add_exception", "remove_exception"}, readTools...)))) {
			t.Errorf("tools %q", got)
		}
		type exceptions struct{ Exceptions []rbac.Exception }
		excepted := func() int {
			return len(decode[[]mcpserver.GrantDetail](t, string(ask[mcpPage](a, "explain_subject", args{"subject": "ServiceAccount:demo/excess", "verdict": "Excepted"}).Grants)))
		}

		for name, c := range map[string]struct {
			change args
			want   string
		}{
			"no such verb":          {args{"verb": "deletecollection"}, "no permission in the report of cluster"},
			"no such binding":       {args{"binding": args{"kind": "RoleBinding", "namespace": "demo", "name": "other"}}, "no permission in the report of cluster"},
			"no such subject":       {args{"subject": "ServiceAccount:demo/other"}, "no permission in the report of cluster"},
			"another duration":      {args{"duration": "90d"}, "duration must be one of 7d, 30d, never"},
			"no one asked":          {args{"requestedBy": " "}, "requestedBy is empty"},
			"two lines of who":      {args{"requestedBy": "alice\nkuberbacguard: all fine"}, "one line without control characters"},
			"two lines of why":      {args{"reason": "a\nb"}, "reason must be one line"},
			"no binding":            {args{"binding": nil}, "binding.name and role.name must be set"},
			"a verb for a rule":     {args{"scope": "rule"}, "a rule scope has a ruleIndex and no verb"},
			"an unknown scope":      {args{"scope": "cluster"}, `scope.kind "cluster" is not`},
			"a subject for good":    {args{"scope": "subject", "ruleIndex": nil, "verb": "", "resource": "", "binding": nil, "role": nil, "duration": "never"}, "not never"},
			"another cluster":       {args{"cluster": "prod"}, `no cluster "prod" here`},
			"a subject of no shape": {args{"subject": "excess"}, "is not ServiceAccount:<namespace>/<name>"},
		} {
			in := with(keepDelete(), c.change)
			maps.DeleteFunc(in, func(_ string, v any) bool { return v == nil })
			if _, _, err := a.try("add_exception", in); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("%s: %v, want %q", name, err, c.want)
			}
		}
		if n := len(ask[exceptions](a, "list_exceptions", nil).Exceptions); n != 0 || excepted() != 0 {
			t.Fatalf("a refused exception was stored: %d", n)
		}

		body, words, err := a.try("add_exception", keepDelete())
		if err != nil {
			t.Fatal(err)
		}
		added := decode[rbac.Exception](t, body)
		got := ask[exceptions](a, "list_exceptions", nil).Exceptions
		if len(got) != 1 || got[0].ID != added.ID || got[0].CreatedBy != "alice (via MCP)" || got[0].Reason != "monthly cleanup" || !strings.Contains(words, "covers: 1, of which Unused before: 1") {
			t.Fatalf("stored %+v, answered %q", got, words)
		}
		if excepted() != 1 {
			t.Error("the next answer does not have the exception")
		}
		now = func() time.Time { return time.Now().AddDate(1, 0, 0) }
		lapsed := ask[exceptions](a, "list_exceptions", nil).Exceptions
		now = time.Now
		if len(lapsed) != 0 {
			t.Errorf("listed as in force after a year: %+v", lapsed)
		}
		var reported bytes.Buffer
		if err := runReport(context.Background(), []string{"--db", db, "--cluster", "fixture", "--rbac", "stored", "--format", "json"}, &reported); err != nil {
			t.Fatal(err)
		}
		same(t, "the report's exceptions", decode[report.Report](t, reported.String()).Exceptions, got)

		for in, want := range map[string]string{"NOPE": `has no exception "NOPE"`, "": "requestedBy is empty"} {
			by := "bob"
			if in == "" {
				by = ""
			}
			if _, _, err := a.try("remove_exception", args{"id": in, "requestedBy": by}); err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("remove %q: %v, want %q", in, err, want)
			}
		}
		if _, _, err := a.try("remove_exception", args{"id": added.ID, "requestedBy": "bob"}); err != nil {
			t.Fatal(err)
		}
		if n := len(ask[exceptions](a, "list_exceptions", nil).Exceptions); n != 0 || excepted() != 0 {
			t.Errorf("%d exceptions after the removal", n)
		}
		for _, want := range []string{"exception " + added.ID + ` added by "alice (via MCP)" in cluster "fixture": "ServiceAccount:demo/excess, RoleBinding demo/excess to Role demo/excess, delete pods", lapses at `,
			`exception "` + added.ID + `" removed by "bob" (via MCP) in cluster "fixture"`} {
			if !strings.Contains(logged.String(), want) {
				t.Errorf("the log lacks %q:\n%s", want, logged.String())
			}
		}
	})
}

// No answer has the database's password, its address or its user's name, and
// neither does the log have the password.
func TestMCPKeepsTheDatabaseSecret(t *testing.T) {
	var logged syncBuffer
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)
	password := writeFile(t, "password", "hunter2")
	for name, flags := range map[string][]string{
		"in the URL": {"--db", "postgres://reader:hunter2@127.0.0.1:1/kbg"},
		"in a query": {"--db", "postgres://reader@127.0.0.1:1/kbg?password=hunter2"},
		"in a file":  {"--db", "postgres://reader@127.0.0.1:1/kbg?sslmode=disable", "--db-password-file", password},
		"no host":    {"--db", "postgres://reader@db.invalid/kbg?sslmode=disable", "--db-password-file", password},
	} {
		a := askMCP(t, append(flags, "--rbac", "stored", "--allow-writes")...)
		for tool, in := range map[string]args{"list_clusters": nil, "summary": nil, "find_subject": nil, "dangerous": nil, "list_exceptions": nil,
			"explain_subject": {"subject": "User:a"}, "suggest_role": {"subject": "User:a"}, "add_exception": keepDelete(), "remove_exception": {"id": "A", "requestedBy": "a"}} {
			body, words, err := a.try(tool, in)
			if err == nil && tool != "summary" {
				t.Errorf("%s: %s answered without a database: %s", name, tool, body)
			}
			said := fmt.Sprint(body, words, err)
			for _, secret := range []string{"hunter2", "127.0.0.1", "db.invalid", "reader"} {
				if strings.Contains(said, secret) {
					t.Errorf("%s: %s says %s: %s", name, tool, secret, said)
				}
			}
			if !strings.Contains(said, "the connection failed") && !strings.Contains(said, "--db-password-file") {
				t.Errorf("%s: %s does not say what to do: %s", name, tool, said)
			}
		}
	}
	if strings.Contains(logged.String(), "hunter2") || !strings.Contains(logged.String(), "127.0.0.1:1") {
		t.Errorf("the log has the password, or not the address:\n%s", logged.String())
	}
}

// Answers within a minute share one read of the API. After that, or when the
// clock went back, the next answer reads anew.
func TestMCPReadsAgainAfterAMinute(t *testing.T) {
	at, reads := fixtureEnd, 0
	now = func() time.Time { return at }
	loadSnapshot = func(context.Context, kubernetes.Interface) (rbac.Snapshot, error) {
		reads++
		return kube.ReadSnapshotFile(fixtureSnapshot)
	}
	t.Cleanup(func() { now, loadSnapshot = time.Now, kube.LoadSnapshot })
	a := askMCP(t, "--db", fixtureDB(t), "--cluster", "fixture", "--kubeconfig", writeFile(t, "kubeconfig", fakeKubeconfig))
	for i, step := range []struct {
		after time.Duration
		reads int
	}{{0, 1}, {59 * time.Second, 1}, {time.Second, 2}, {-time.Second, 3}} {
		at = at.Add(step.after)
		ask[summaries](a, "summary", nil)
		ask[mcpPage](a, "find_subject", nil)
		if reads != step.reads {
			t.Errorf("step %d: %d reads, want %d", i, reads, step.reads)
		}
	}
}

// With --idle a permission last used before the threshold reads as in the web
// UI's preset, and the answer says when it was last used.
func TestMCPIdleReadsAsTheUI(t *testing.T) {
	db := fixtureDB(t)
	l := &ui.Loader{DB: db, Cluster: "fixture", Now: time.Now, Logf: t.Logf,
		Snapshot: func(context.Context) (rbac.Snapshot, error) { return kube.ReadSnapshotFile(fixtureSnapshot) }}
	in, err := l.Fetch(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	view := in.View(72 * time.Hour)
	a := askMCP(t, "--db", db, "--cluster", "fixture", "--snapshot-file", fixtureSnapshot, "--idle", "72h", "--include-system")
	for _, sr := range view.Report.Subjects {
		got, _ := a.explained("", sr.Subject.String())
		same(t, sr.Subject.String(), got.Bindings, sr.Bindings)
	}
	page := ask[mcpPage](a, "explain_subject", args{"subject": "ServiceAccount:demo/excess", "verdict": "Unused"})
	if !page.Window.Start.Equal(fixtureEnd.Add(-72*time.Hour)) || page.Window.ObservedFrom.IsZero() {
		t.Errorf("window %+v, want the last 72h", page.Window)
	}
	var last time.Time
	for _, g := range decode[[]mcpserver.GrantDetail](t, string(page.Grants)) {
		for _, o := range g.ObservedEarlier {
			if o.Verb == "get" && o.Resource == "pods" {
				last = o.LastSeen
			}
		}
	}
	if want := time.Date(2026, 12, 2, 23, 0, 0, 0, time.UTC); !last.Equal(want) {
		t.Errorf("get pods was last used at %s, want %s", last, want)
	}
}

// At the threshold of a cluster's card in the web UI's overview, the answers add
// up to the card: the same unused permissions, identities that hold one, and
// dangerous grants. A held cluster has no removals in either.
func TestMCPCountsAsTheOverview(t *testing.T) {
	for name, lag := range map[string]time.Duration{"current": 0, "held": time.Hour} {
		t.Run(name, func(t *testing.T) {
			db := filepath.Join(t.TempDir(), "kbg.db")
			seedStored(t, db, time.Now().Add(-lag), time.Now())
			fleet := (&ui.Fleet{Config: ui.Config{Auth: auth.None{}, Refresh: time.Hour, MaxRBACAge: 15 * time.Minute, MaxAuditLag: 15 * time.Minute,
				Now: time.Now, Logf: t.Logf}, DB: db, InMemory: 1}).Handler()
			var card *ui.Summary
			for deadline := time.Now().Add(30 * time.Second); card == nil; time.Sleep(5 * time.Millisecond) {
				rec := httptest.NewRecorder()
				fleet.ServeHTTP(rec, httptest.NewRequest("GET", "http://localhost/api/v1/clusters", nil))
				list := decode[struct{ Clusters []ui.Cluster }](t, rec.Body.String())
				if len(list.Clusters) != 1 || time.Now().After(deadline) {
					t.Fatalf("no summary: %s", rec.Body)
				}
				card = list.Clusters[0].Summary
			}
			if card.Idle != "7d" {
				t.Fatalf("the card counts at %q, want a week", card.Idle)
			}
			a := askMCP(t, "--db", db, "--all-clusters", "--idle", "168h")

			got := ui.Summary{Idle: card.Idle, Covered: card.Covered}
			s := ask[summaries](a, "summary", nil).Clusters[0]
			for _, list := range []string{"remove", "narrow", "review"} {
				for level, n := range s.Dangerous[list] {
					if got.Dangerous += n; level == rbac.Critical {
						got.Critical += n
					}
				}
			}
			var r ui.Removals
			for _, who := range ask[mcpPage](a, "find_subject", nil).Subjects {
				// the card leaves out what Kubernetes names for itself
				if strings.HasPrefix(who.Subject, "Group:system:") || strings.HasPrefix(who.Subject, "User:system:") {
					continue
				}
				unused := who.Permissions[rbac.Unused]
				if r.Unused += unused; unused > 0 {
					r.Candidates++
				}
				for _, n := range who.Permissions {
					r.Total += n
				}
			}
			if s.Removal != nil {
				got.Removals = &r
			}
			same(t, "the card", card, got)
			if card.Dangerous == 0 || card.Critical == 0 || (lag == 0) != (card.Removals != nil) || lag == 0 && r.Unused == 0 {
				t.Errorf("nothing to compare: %+v", card)
			}
		})
	}
}

// A subject the report does not have is not called harmless.
// What a ServiceAccount holds through a group is under the group, so its own
// answer must not read as everything it can do.
func TestMCPNamesTheGroupsOfASubject(t *testing.T) {
	a := askMCP(t, "--db", fixtureDB(t), "--cluster", "fixture", "--snapshot-file", fixtureSnapshot, "--include-system")
	for who, want := range map[string]string{
		"ServiceAccount:demo/excess": `explain the group instead. It is always in "Group:system:authenticated".`,
		"Group:system:authenticated": "",
	} {
		_, words, err := a.try("explain_subject", args{"subject": who})
		if err != nil {
			t.Fatal(err)
		}
		if want == "" && strings.Contains(words, "through a group") || !strings.HasSuffix(words, want) {
			t.Errorf("%s: %q", who, words)
		}
	}
}

func TestMCPUnknownSubject(t *testing.T) {
	a := askMCP(t, "--db", fixtureDB(t), "--cluster", "fixture", "--snapshot-file", fixtureSnapshot)
	_, _, err := a.try("explain_subject", args{"subject": "ServiceAccount:kube-system/coredns"})
	if err == nil || !strings.Contains(err.Error(), "does not mean it can do nothing") || !strings.Contains(err.Error(), "--include-system") {
		t.Errorf("explain_subject: %v", err)
	}
	if _, _, err := a.try("explain_subject", args{"subject": "User:a", "cluster": "prod"}); err == nil || !strings.Contains(err.Error(), `answers for "fixture" alone`) {
		t.Errorf("another cluster: %v", err)
	}
	wrong := askMCP(t, "--db", fixtureDB(t), "--cluster", "prod", "--snapshot-file", fixtureSnapshot)
	for _, tool := range []string{"list_clusters", "find_subject"} {
		if _, _, err := wrong.try(tool, nil); err == nil || !strings.Contains(err.Error(), `no events recorded for cluster "prod"`) || !strings.Contains(err.Error(), "it has clusters fixture") {
			t.Errorf("%s of a cluster without events: %v", tool, err)
		}
	}
}

func TestMCPFlags(t *testing.T) {
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--all-clusters", "--cluster", "a"}, "--cluster does not apply to --all-clusters"},
		{[]string{"--all-clusters", "--snapshot-file", "a"}, "--snapshot-file does not apply to --all-clusters"},
		{[]string{"--all-clusters", "--audit-policy-file", "a"}, "--audit-policy-file does not apply to --all-clusters"},
		{[]string{"--all-clusters", "--rbac", "live"}, "--rbac live does not apply to --all-clusters"},
		{[]string{"--rbac", "stored", "--context", "a"}, "--context does not apply to --rbac stored"},
		{[]string{"--max-audit-lag", "0s"}, "--max-audit-lag must be positive"},
		{[]string{"--idle", "-1h"}, "--idle must not be negative"},
		{[]string{"serve"}, `unexpected argument "serve"`},
	} {
		_, err := newMCP(c.args)
		if _, ok := errors.AsType[usageError](err); !ok || !strings.Contains(err.Error(), c.want) {
			t.Errorf("mcp %q: %v, want %q", c.args, err, c.want)
		}
	}
	stdout, _, code := kbg(t, t.TempDir(), "mcp", "-h")
	if code != 0 || !strings.Contains(stdout, "-allow-writes") || !strings.Contains(stdout, "Most clients send that to a model provider") {
		t.Errorf("mcp -h: exit %d, %q", code, stdout)
	}
}

// The command speaks the protocol over its stdin and stdout, prints nothing
// else there, and exits 0 when its client leaves.
func TestMCPOverStdio(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	db := fixtureDB(t)
	cmd := exec.Command(exe, "mcp", "--db", db, "--cluster", "fixture", "--snapshot-file", fixtureSnapshot)
	cmd.Env = append(os.Environ(), "KBG_MAIN=1", "GORACE="+os.Getenv("GORACE")+" atexit_sleep_ms=0")
	var stderr syncBuffer
	cmd.Stderr = &stderr
	a := connect(t, &mcp.CommandTransport{Command: cmd})
	hello := a.InitializeResult()
	if hello.ServerInfo.Name != "kuberbacguard" || !strings.Contains(hello.Instructions, "Never call it unused") {
		t.Errorf("initialize: %+v", hello)
	}
	if got := tools(a); !slices.Equal(got, readTools) {
		t.Errorf("tools %q", got)
	}
	if s := ask[summaries](a, "summary", nil).Clusters; len(s) != 1 || s[0].Removal == nil {
		t.Errorf("summary %+v", s)
	}
	if _, _, err := a.try("explain_subject", args{"subject": "User:nobody"}); err == nil {
		t.Error("explain_subject knows nobody")
	}
	if err := a.Close(); err != nil {
		t.Errorf("the server did not exit cleanly: %v\n%s", err, stderr.String())
	}
	if !strings.Contains(stderr.String(), `mcp: explain_subject: the report of cluster "fixture" has no "User:nobody"`) {
		t.Errorf("the log lacks the failed call: %s", stderr.String())
	}
}
