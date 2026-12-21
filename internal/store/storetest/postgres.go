package storetest

import (
	"context"
	"crypto/rand"
	"database/sql"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"

	_ "github.com/lib/pq" // registers the "postgres" database/sql driver
)

var admin = sync.OnceValues(func() (*sql.DB, error) { return sql.Open("postgres", os.Getenv("KRG_TEST_POSTGRES")) })

// Postgres is a NewDB for the Postgres server KRG_TEST_POSTGRES names, a
// postgres:// URL with no password (PGPASSWORD gives it), such as the one
// hack/pg.sh sets. Each call makes a schema of its own, dropped when the test
// ends, and returns the URL that opens it. Without the variable the test is
// skipped.
func Postgres(tb testing.TB) string {
	tb.Helper()
	base := os.Getenv("KRG_TEST_POSTGRES")
	if base == "" {
		tb.Skip("KRG_TEST_POSTGRES names no Postgres server; hack/pg.sh starts one")
	}
	db, err := admin()
	if err != nil {
		tb.Fatal(err)
	}
	schema := "krg_" + strings.ToLower(rand.Text())
	if _, err := db.ExecContext(context.Background(), `CREATE SCHEMA `+schema); err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() {
		if _, err := db.ExecContext(context.Background(), `DROP SCHEMA `+schema+` CASCADE`); err != nil {
			tb.Error(err)
		}
	})
	u, err := url.Parse(base)
	if err != nil {
		tb.Fatal(err)
	}
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	return u.String()
}
