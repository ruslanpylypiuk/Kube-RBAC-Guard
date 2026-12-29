package audit

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

// fuzzSeeds are the recorded kind events, the EKS line and cuts of it.
func fuzzSeeds(f *testing.F) [][]byte {
	file, err := os.Open("testdata/kind-events.jsonl")
	if err != nil {
		f.Fatal(err)
	}
	defer file.Close()
	var seeds [][]byte
	sc := bufio.NewScanner(file)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		seeds = append(seeds, bytes.Clone(sc.Bytes()))
	}
	if err := sc.Err(); err != nil {
		f.Fatal(err)
	}
	seeds = append(seeds, []byte(eksCreate))
	for _, cut := range []string{`"note":"BO`, `"apiVersion":"v1"},`, `"authorization.k8s.`, `"namespace":"de`} {
		seeds = append(seeds, []byte(eksCreate[:strings.Index(eksCreate, cut)+len(cut)]))
	}
	return seeds
}

// topLevelKeys lists the keys of the members a JSON object starts with,
// read the way salvage reads them: up to the first one that does not decode.
func topLevelKeys(line []byte) []string {
	dec := json.NewDecoder(bytes.NewReader(line))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil
	}
	var keys []string
	for {
		t, err := dec.Token()
		if err != nil {
			return keys
		}
		key, ok := t.(string)
		if !ok {
			return keys
		}
		var v json.RawMessage
		if dec.Decode(&v) != nil {
			return keys
		}
		keys = append(keys, key)
	}
}

// Decode never panics, never keeps a body, and salvages only fields the cut
// line holds: every field of a salvaged event that is set comes from a key
// of the input, except the decision, stage and time Decode adds.
func FuzzDecode(f *testing.F) {
	for _, s := range fuzzSeeds(f) {
		f.Add(s)
	}
	at := time.Date(2026, 12, 14, 10, 0, 1, 0, time.UTC)
	f.Fuzz(func(t *testing.T, line []byte) {
		ev, got := Decode(line, at)
		again, gotAgain := Decode(line, at)
		if got != gotAgain || !reflect.DeepEqual(ev, again) {
			t.Fatalf("Decode is not deterministic: %v then %v", got, gotAgain)
		}
		if got == Malformed {
			if ev != nil {
				t.Fatalf("a malformed line gave an event: %+v", ev)
			}
			return
		}
		if ev.RequestObject != nil || ev.ResponseObject != nil {
			t.Fatal("a body was kept")
		}
		if got == Whole {
			return
		}
		if json.Valid(line) {
			t.Fatalf("a valid line was salvaged as truncated: %q", line)
		}
		if ev.User.Username == "" || ev.Verb == "" || ev.ObjectRef == nil || ev.ObjectRef.Resource == "" ||
			ev.Annotations[DecisionAnnotation] != decisionAllow || ev.Annotations[TruncatedAnnotation] != "true" {
			t.Fatalf("salvaged event lacks the request or the marks: %+v", ev)
		}
		in := topLevelKeys(line)
		out, err := json.Marshal(ev)
		if err != nil {
			t.Fatal(err)
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(out, &fields); err != nil {
			t.Fatal(err)
		}
		for key, v := range fields {
			switch key {
			case "annotations", "stage", "stageTimestamp":
				continue // set by Decode
			}
			switch string(v) {
			case `""`, "null", "{}", "[]", "0", "false":
				continue // not set
			}
			found := false
			for _, k := range in {
				// encoding/json matches keys case-insensitively.
				if strings.EqualFold(k, key) {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("salvaged field %q = %s is not in the input %q", key, v, line)
			}
		}
	})
}

// Normalize never panics, gives the same result for the same event, keys
// non-resource requests by path without the query string, credits an
// impersonator with an impersonate access, and returns keys and groups that
// are text: valid UTF-8 with no NUL, which every store can hold.
func FuzzNormalize(f *testing.F) {
	for _, s := range fuzzSeeds(f) {
		f.Add(s, "kind", false, "")
		f.Add(s, "eks", true, "watch=true&resourceVersion=1")
	}
	f.Add([]byte(`{"auditID":"a","stage":"ResponseComplete","requestURI":"/metrics?x=1","verb":"get","user":{"username":"system:serviceaccount:mon:prom"},"annotations":{"authorization.k8s.io/decision":"allow"}}`), "kind", false, "y=2")
	f.Add([]byte(`{"auditID":"b","stage":"ResponseComplete","requestURI":"/api/%ff%00/%c3%28","verb":"get","user":{"username":"al\u0000ice","groups":["o\u0000ps"]},"annotations":{"authorization.k8s.io/decision":"allow"}}`), "kind", true, "")
	f.Add([]byte(`{"auditID":"c","stage":"ResponseComplete","requestURI":"/api/v1/namespaces/a/pods/p","verb":"get","user":{"username":"ops"},"impersonatedUser":{"username":"system:serviceaccount:n\u0000s:b","uid":"u\u0000","groups":["g\u0000"],"extra":{"k\u0000":["v\u0000"]}},"objectRef":{"resource":"pods","namespace":"a\u0000","name":"p\u0000","subresource":"s\u0000"},"annotations":{"authorization.k8s.io/decision":"allow"}}`), "kind", true, "")
	f.Fuzz(func(t *testing.T, line []byte, cluster string, keepNames bool, query string) {
		ev, _ := Decode(line, time.Unix(0, 0))
		if ev == nil {
			return
		}
		keep := func(string, string, string) bool { return keepNames }
		outcome, accesses := NewNormalizer(cluster, keep, nil, 0).Normalize(ev)
		outcome2, accesses2 := NewNormalizer(cluster, keep, nil, 0).Normalize(ev)
		if outcome != outcome2 || !reflect.DeepEqual(accesses, accesses2) {
			t.Fatalf("Normalize is not deterministic: %v %+v then %v %+v", outcome, accesses, outcome2, accesses2)
		}

		impersonator := rbac.ParseUser(ev.User.Username)
		impersonator.Namespace, impersonator.Name = Text(impersonator.Namespace), Text(impersonator.Name)
		impersonated := false
		for _, a := range accesses {
			if a.Key.Cluster != cluster {
				t.Fatalf("access in cluster %q, want %q", a.Key.Cluster, cluster)
			}
			if a.Key.Subject.Kind != rbac.KindUser && a.Key.Subject.Kind != rbac.KindServiceAccount {
				t.Fatalf("access by subject kind %q", a.Key.Subject.Kind)
			}
			if a.Key.Verb == "impersonate" && a.Key.Subject == impersonator {
				impersonated = true
			}
			for _, s := range append(keyStrings(a.Key), a.Groups...) {
				if !storable(s) {
					t.Fatalf("key %+v holds %q, which is not text", a.Key, s)
				}
			}
		}
		if len(accesses) > 0 && ev.ImpersonatedUser != nil && !impersonated {
			t.Fatalf("impersonation by %s credited no impersonate access: %+v", impersonator, accesses)
		}
		if ev.ImpersonatedUser == nil {
			for _, a := range accesses {
				if a.Key.Subject != impersonator {
					t.Fatalf("access by %s for a request of %s without impersonation", a.Key.Subject, impersonator)
				}
			}
		}

		// The query string never reaches a key.
		withQuery := *ev
		withQuery.RequestURI += "?" + query
		_, queried := NewNormalizer(cluster, keep, nil, 0).Normalize(&withQuery)
		if len(queried) != len(accesses) {
			t.Fatalf("a query string changed the accesses: %+v then %+v", accesses, queried)
		}
		for i := range accesses {
			if queried[i].Key != accesses[i].Key {
				t.Fatalf("a query string changed key %+v to %+v", accesses[i].Key, queried[i].Key)
			}
		}
	})
}

// Text leaves text alone, makes anything else text, and is idempotent.
func FuzzText(f *testing.F) {
	for _, s := range []string{"", "café", "/api/\xff", "a\x00b", "\xc3(", "\xed\xa0\x80", "12345678\x00", "1234567\x80"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		got := Text(s)
		if isText(s) != storable(s) || !storable(got) || (got == s) != storable(s) || Text(got) != got {
			t.Fatalf("Text(%q) = %q; isText %v, storable %v", s, got, isText(s), storable(s))
		}
	})
}
