package store

import (
	"database/sql"
	"encoding/json"
	"regexp"
	"strings"
	"time"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

// schema is the store's tables, all but ownersTables, as SQLite takes them.
// postgresSchema renders the same text for Postgres.
const schema = `
CREATE TABLE IF NOT EXISTS usage (
	cluster           TEXT   NOT NULL,
	subject_kind      TEXT   NOT NULL,
	subject_namespace TEXT   NOT NULL,
	subject_name      TEXT   NOT NULL,
	verb              TEXT   NOT NULL,
	api_group         TEXT   NOT NULL,
	resource          TEXT   NOT NULL,
	subresource       TEXT   NOT NULL,
	namespace         TEXT   NOT NULL,
	name              TEXT   NOT NULL,
	non_resource_url  TEXT   NOT NULL,
	count             BIGINT NOT NULL,
	first_seen        BIGINT NOT NULL,
	last_seen         BIGINT NOT NULL,
	groups            TEXT   NOT NULL,
	common_groups     TEXT   NOT NULL DEFAULT '[]',
	` + usageKey + `
);
CREATE TABLE IF NOT EXISTS windows (
	cluster          TEXT   NOT NULL PRIMARY KEY,
	start_at         BIGINT NOT NULL,
	end_at           BIGINT NOT NULL,
	events_seen      BIGINT NOT NULL,
	events_counted   BIGINT NOT NULL,
	events_denied    BIGINT NOT NULL,
	events_malformed BIGINT NOT NULL,
	sources          TEXT   NOT NULL,
	named_resources  TEXT   NOT NULL,
	gaps             TEXT   NOT NULL,
	webhook_batches_received BIGINT NOT NULL DEFAULT 0,
	webhook_batches_rejected BIGINT NOT NULL DEFAULT 0,
	webhook_batches_throttled BIGINT NOT NULL DEFAULT 0,
	events_truncated BIGINT NOT NULL DEFAULT 0,
	seen             TEXT   NOT NULL DEFAULT '{}',
	settled_at       BIGINT NOT NULL DEFAULT 0,
	events_duplicate BIGINT NOT NULL DEFAULT 0,
	events_received  BIGINT NOT NULL DEFAULT 0,
	events_undecided BIGINT NOT NULL DEFAULT 0,
	events_unauthenticated BIGINT NOT NULL DEFAULT 0,
	cluster_uid      TEXT   NOT NULL DEFAULT '',
	audit_policies   TEXT   NOT NULL DEFAULT '[]'
);
CREATE TABLE IF NOT EXISTS cursors (
	cluster  TEXT NOT NULL,
	source   TEXT NOT NULL,
	position BLOB,
	pending  TEXT NOT NULL,
	PRIMARY KEY (cluster, source)
);
CREATE TABLE IF NOT EXISTS exceptions (
	id                TEXT   NOT NULL PRIMARY KEY,
	cluster           TEXT   NOT NULL,
	subject_kind      TEXT   NOT NULL,
	subject_namespace TEXT   NOT NULL,
	subject_name      TEXT   NOT NULL,
	binding_kind      TEXT   NOT NULL,
	binding_namespace TEXT   NOT NULL,
	binding_name      TEXT   NOT NULL,
	role_kind         TEXT   NOT NULL,
	role_namespace    TEXT   NOT NULL,
	role_name         TEXT   NOT NULL,
	scope             TEXT   NOT NULL,
	until_at          BIGINT,
	reason            TEXT   NOT NULL,
	created_by        TEXT   NOT NULL,
	created_at        BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS snapshots (
	cluster        TEXT    NOT NULL PRIMARY KEY,
	taken_at       BIGINT  NOT NULL,
	checked_at     BIGINT  NOT NULL,
	sha256         BLOB    NOT NULL,
	rbac           BLOB    NOT NULL,
	workloads      BLOB    NOT NULL,
	workloads_read BOOLEAN NOT NULL
);`

// ownersTables are the last of the store's tables. They are apart because on
// Postgres only the login that owns windows creates them: any other would own
// the table and lock the owner of the rest out of it.
const ownersTables = `
CREATE TABLE IF NOT EXISTS history (
	cluster     TEXT   NOT NULL PRIMARY KEY,
	from_at     BIGINT NOT NULL,
	unbroken_at BIGINT NOT NULL,
	checked_at  BIGINT NOT NULL,
	gap         BIGINT NOT NULL,
	sha256      BLOB   NOT NULL,
	body        BLOB   NOT NULL
);
CREATE TABLE IF NOT EXISTS births (
	cluster   TEXT   NOT NULL,
	resource  TEXT   NOT NULL,
	namespace TEXT   NOT NULL,
	name      TEXT   NOT NULL,
	born_at   BIGINT NOT NULL,
	PRIMARY KEY (cluster, resource, namespace, name)
);`

const usageKey = `PRIMARY KEY (cluster, subject_kind, subject_namespace, subject_name, verb, api_group,
	             resource, subresource, namespace, name, non_resource_url)`

// postgresSchema is schema for Postgres. Every TEXT column sorts by byte, as
// SQLite does, so rows come back in one order from either store. BLOB is
// BYTEA. A usage key may be too long for a Postgres index, so usage is keyed
// by key_hash, the SHA-256 of the key, and keeps every key column. meta holds
// min_version, the oldest store version that may open the database.
//
//nolint:gosec // G202: constant schema text
var postgresSchema = postgresDDL(strings.Replace(schema, usageKey, "key_hash          BYTEA  NOT NULL,\n\tPRIMARY KEY (cluster, key_hash)", 1)) + `
CREATE TABLE IF NOT EXISTS meta (
	name  TEXT COLLATE "C" NOT NULL PRIMARY KEY,
	value BIGINT NOT NULL
);
INSERT INTO meta (name, value) VALUES ('min_version', 1) ON CONFLICT (name) DO NOTHING;`

var textType = regexp.MustCompile(`\bTEXT\b`)

// postgresDDL renders column types of SQLite's syntax for Postgres.
func postgresDDL(ddl string) string {
	return strings.ReplaceAll(textType.ReplaceAllLiteralString(ddl, `TEXT COLLATE "C"`), "BLOB", "BYTEA")
}

// added lists the columns later phases introduced, with their definition and
// the value a row stored before them has. A usage row stored before
// common_groups has none, so no Group binding stands in for another grant on
// its key.
var added = []struct{ table, name, def, zero string }{
	{"windows", "webhook_batches_received", "BIGINT NOT NULL DEFAULT 0", "0"},
	{"windows", "webhook_batches_rejected", "BIGINT NOT NULL DEFAULT 0", "0"},
	{"windows", "webhook_batches_throttled", "BIGINT NOT NULL DEFAULT 0", "0"},
	{"windows", "events_truncated", "BIGINT NOT NULL DEFAULT 0", "0"},
	{"windows", "seen", "TEXT NOT NULL DEFAULT '{}'", "'{}'"},
	{"windows", "settled_at", "BIGINT NOT NULL DEFAULT 0", "0"},
	{"windows", "events_duplicate", "BIGINT NOT NULL DEFAULT 0", "0"},
	{"windows", "events_received", "BIGINT NOT NULL DEFAULT 0", "0"},
	{"windows", "events_undecided", "BIGINT NOT NULL DEFAULT 0", "0"},
	{"windows", "events_unauthenticated", "BIGINT NOT NULL DEFAULT 0", "0"},
	{"usage", "common_groups", "TEXT NOT NULL DEFAULT '[]'", "'[]'"},
	{"windows", "cluster_uid", "TEXT NOT NULL DEFAULT ''", "''"},
	{"windows", "audit_policies", "TEXT NOT NULL DEFAULT '[]'", "'[]'"},
}

// selectList lists names for a SELECT from table, each column the database
// lacks, by missing, replaced by its default.
func selectList(missing map[string]string, table string, names ...string) string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = n
		if zero, ok := missing[table+"."+n]; ok {
			out[i] = zero + " AS " + n
		}
	}
	return strings.Join(out, ", ")
}

// windowColumns are the columns of a windows row after cluster, in the order
// windowRow.dest scans them and windowValues gives them.
var windowColumns = []string{"start_at", "end_at", "events_seen", "events_counted", "events_denied", "events_malformed",
	"sources", "named_resources", "gaps", "webhook_batches_received", "webhook_batches_rejected", "webhook_batches_throttled",
	"events_truncated", "seen", "settled_at", "events_duplicate", "events_received", "events_undecided", "events_unauthenticated",
	"cluster_uid", "audit_policies"}

// windowRow holds the columns of a windows row that a read decodes.
type windowRow struct {
	start, end, settled                  int64
	sources, named, gaps, seen, policies string
}

func (r *windowRow) dest(w *rbac.Window) []any {
	return []any{&r.start, &r.end, &w.EventsSeen, &w.EventsCounted, &w.EventsDenied, &w.EventsMalformed, &r.sources, &r.named, &r.gaps,
		&w.WebhookBatches.Received, &w.WebhookBatches.Rejected, &w.WebhookBatches.Throttled, &w.EventsTruncated, &r.seen, &r.settled,
		&w.EventsDuplicate, &w.EventsReceived, &w.EventsUndecided, &w.EventsUnauthenticated, &w.ClusterUID, &r.policies}
}

func (r windowRow) decode(w *rbac.Window) error {
	w.Start, w.End, w.Settled = fromNanos(r.start), fromNanos(r.end), fromNanos(r.settled)
	for _, f := range []struct {
		src string
		dst any
	}{{r.sources, &w.Sources}, {r.named, &w.NamedResources}, {r.gaps, &w.Gaps}, {r.seen, &w.Seen}, {r.policies, &w.AuditPolicies}} {
		if err := json.Unmarshal([]byte(f.src), f.dst); err != nil {
			return err
		}
	}
	if len(w.Sources) == 0 {
		w.Sources = nil
	}
	if len(w.NamedResources) == 0 {
		w.NamedResources = nil
	}
	if len(w.Gaps) == 0 {
		w.Gaps = nil
	}
	if len(w.Seen) == 0 {
		w.Seen = nil
	}
	if len(w.AuditPolicies) == 0 {
		w.AuditPolicies = nil
	}
	return nil
}

// windowValues returns cluster and the values of windowColumns.
func windowValues(w rbac.Window) []any {
	sources, _ := json.Marshal(nonNil(w.Sources))
	named, _ := json.Marshal(nonNilNamed(w.NamedResources))
	gaps, _ := json.Marshal(nonNilGaps(w.Gaps))
	seen, _ := json.Marshal(nonNilSeen(w.Seen))
	policies, _ := json.Marshal(append([]rbac.AuditPolicy{}, w.AuditPolicies...))
	return []any{w.Cluster, toNanos(w.Start), toNanos(w.End), w.EventsSeen, w.EventsCounted, w.EventsDenied,
		w.EventsMalformed, string(sources), string(named), string(gaps),
		w.WebhookBatches.Received, w.WebhookBatches.Rejected, w.WebhookBatches.Throttled,
		w.EventsTruncated, string(seen), toNanos(w.Settled), w.EventsDuplicate, w.EventsReceived,
		w.EventsUndecided, w.EventsUnauthenticated, w.ClusterUID, string(policies)}
}

// usageColumns are the key and value columns of a usage row after cluster,
// in the order usageRow.dest scans them, which is also the order of the key.
var usageColumns = []string{"subject_kind", "subject_namespace", "subject_name", "verb", "api_group", "resource",
	"subresource", "namespace", "name", "non_resource_url", "count", "first_seen", "last_seen", "groups", "common_groups"}

// usageRow holds the columns of a usage row that a read decodes.
type usageRow struct {
	kind, groups, common string
	first, last          int64
}

func (r *usageRow) dest(u *rbac.Usage) []any {
	return []any{&r.kind, &u.Subject.Namespace, &u.Subject.Name, &u.Verb, &u.APIGroup, &u.Resource,
		&u.Subresource, &u.Namespace, &u.Name, &u.NonResourceURL, &u.Count, &r.first, &r.last, &r.groups, &r.common}
}

func (r usageRow) decode(u *rbac.Usage) error {
	u.Subject.Kind = rbac.SubjectKind(r.kind)
	u.FirstSeen, u.LastSeen = fromNanos(r.first), fromNanos(r.last)
	if err := json.Unmarshal([]byte(r.groups), &u.Groups); err != nil {
		return err
	}
	if err := json.Unmarshal([]byte(r.common), &u.CommonGroups); err != nil {
		return err
	}
	if len(u.Groups) == 0 {
		u.Groups = nil
	}
	if len(u.CommonGroups) == 0 {
		u.CommonGroups = nil
	}
	return nil
}

// scanUsage reads and closes the rows of a query of cluster's usage that
// selects usageColumns.
func scanUsage(rows *sql.Rows, cluster string) ([]rbac.Usage, error) {
	defer rows.Close()
	var out []rbac.Usage
	for rows.Next() {
		u := rbac.Usage{AccessKey: rbac.AccessKey{Cluster: cluster}}
		var r usageRow
		if err := rows.Scan(r.dest(&u)...); err != nil {
			return nil, err
		}
		if err := r.decode(&u); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// scanCursors reads and closes the rows of a query that selects source,
// position and pending.
func scanCursors(rows *sql.Rows) ([]rbac.Cursor, error) {
	defer rows.Close()
	var out []rbac.Cursor
	for rows.Next() {
		var c rbac.Cursor
		var pending string
		if err := rows.Scan(&c.Source, &c.Position, &pending); err != nil {
			return nil, err
		}
		if err := decodePending(&c, pending); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func decodePending(c *rbac.Cursor, pending string) error {
	if err := json.Unmarshal([]byte(pending), &c.Pending); err != nil {
		return err
	}
	if len(c.Pending) == 0 {
		c.Pending = nil
	}
	return nil
}

func toNanos(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixNano()
}

func fromNanos(n int64) time.Time {
	if n == 0 {
		return time.Time{}
	}
	return time.Unix(0, n).UTC()
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func nonNilGaps(s []rbac.Gap) []rbac.Gap {
	if s == nil {
		return []rbac.Gap{}
	}
	return s
}

func nonNilSeen(m map[string]rbac.Span) map[string]rbac.Span {
	if m == nil {
		return map[string]rbac.Span{}
	}
	return m
}

func nonNilNamed(s []rbac.NamedResource) []rbac.NamedResource {
	if s == nil {
		return []rbac.NamedResource{}
	}
	return s
}
