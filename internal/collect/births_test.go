package collect

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	auditv1 "k8s.io/apiserver/pkg/apis/audit/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/audit"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store"
)

// memory is a store of births and of the number of events counted. births, or
// flush, gives the error of the nth call when it is set.
type memory struct {
	store.Writer
	births, flush func(n int) error
	// calls has every call in order, and stored what they left.
	calls   []string
	stored  map[string]time.Time
	counted int64
	uid     string
}

func (*memory) Window(context.Context, string) (rbac.Window, error) { return rbac.Window{}, nil }

func (*memory) Cursor(context.Context, string, string) (rbac.Cursor, error) {
	return rbac.Cursor{}, nil
}

func (m *memory) called(what string, fail func(int) error) error {
	n := 0
	for _, c := range m.calls {
		if c == what {
			n++
		}
	}
	m.calls = append(m.calls, what)
	if fail == nil {
		return nil
	}
	return fail(n)
}

func (m *memory) RecordBirths(_ context.Context, _, uid string, births []rbac.Birth) error {
	if err := m.called("births", m.births); err != nil {
		return err
	}
	if m.stored == nil {
		m.stored = map[string]time.Time{}
	}
	m.uid = uid
	for _, b := range births {
		k := b.Namespace + "/" + b.Name
		m.stored[k] = latest(m.stored[k], b.At)
	}
	return nil
}

func (m *memory) Flush(_ context.Context, _ []rbac.Usage, w rbac.Window, _ rbac.Cursor) error {
	if err := m.called("flush", m.flush); err != nil {
		return err
	}
	m.counted += w.EventsCounted
	return nil
}

type errGrant struct{}

func (errGrant) Error() string    { return "permission denied" }
func (errGrant) NeedsGrant() bool { return true }

func onServiceAccount(id, verb, name, sub string, code int32, at time.Time) *auditv1.Event {
	return &auditv1.Event{AuditID: types.UID(id), Stage: auditv1.StageResponseComplete, Verb: verb, RequestURI: "/api/v1/namespaces/demo/serviceaccounts",
		ObjectRef:      &auditv1.ObjectReference{Resource: "serviceaccounts", Subresource: sub, Namespace: "demo", Name: name},
		ResponseStatus: &metav1.Status{Code: code}, Annotations: map[string]string{audit.DecisionAnnotation: "allow"},
		RequestReceivedTimestamp: metav1.NewMicroTime(at.Add(-time.Second)), StageTimestamp: metav1.NewMicroTime(at)}
}

func creates(name string, at time.Time) *auditv1.Event {
	return onServiceAccount("create-"+name+at.String(), "create", name, "", 201, at)
}

// A ServiceAccount is stored with the latest time it was created, before the
// events that did it are counted. Its tokens and its labels date nothing.
func TestBirthsAreStoredBeforeTheirEvents(t *testing.T) {
	at := func(sec int) time.Time { return base.Add(time.Duration(sec) * time.Second) }
	st := &memory{}
	var c *Collector
	src := steps(func(emit func(...*auditv1.Event)) {
		emit(onServiceAccount("token", "create", "old", "token", 201, at(1)), onServiceAccount("label", "patch", "old", "", 200, at(2)))
		c.Flush(context.Background())
		emit(creates("late", at(20)), creates("late", at(10)), onServiceAccount("apply", "patch", "applied", "", 201, at(30)),
			onServiceAccount("token", "create", "late", "token", 201, at(40)))
		c.Flush(context.Background())
		emit(creates("late", at(50)))
	})
	c = New(Config{Cluster: "kind", SourceID: "test", FlushInterval: time.Hour, ClusterUID: "uid-a"}, st)
	if err := c.Run(context.Background(), src); err != nil {
		t.Fatal(err)
	}
	if want := []string{"flush", "births", "flush", "births", "flush"}; !slices.Equal(st.calls, want) {
		t.Errorf("calls %q, want %q", st.calls, want)
	}
	if want := map[string]time.Time{"demo/late": at(50), "demo/applied": at(30)}; !maps.Equal(st.stored, want) || st.uid != "uid-a" {
		t.Errorf("births %v of %q, want %v", st.stored, st.uid, want)
	}
}

// steps is a source that emits what f does, in order.
type steps func(emit func(...*auditv1.Event))

func (f steps) Run(_ context.Context, _ rbac.Cursor, emit func(*auditv1.Event, rbac.Cursor) error) error {
	var err error
	f(func(evs ...*auditv1.Event) {
		for _, ev := range evs {
			err = errors.Join(err, emit(ev, rbac.Cursor{}))
		}
	})
	return err
}

// Births that cannot be stored hold up the count of their events as a failed
// flush does: a store that was busy is tried again and nothing is lost, and
// any other error stops the collector before it commits a cursor.
func TestBirthsThatFailHoldTheFlush(t *testing.T) {
	broken := errors.New("disk full")
	for name, tc := range map[string]struct {
		births func(n int) error
		calls  []string
		err    error
	}{
		"busy twice": {func(n int) error {
			if n < 2 {
				return errBusy{}
			}
			return nil
		}, []string{"births", "births", "births", "flush"}, nil},
		"busy for good": {func(int) error { return errBusy{} }, []string{"births", "births", "births"}, errBusy{}},
		"broken":        {func(int) error { return broken }, []string{"births"}, broken},
	} {
		t.Run(name, func(t *testing.T) {
			st := &memory{births: tc.births}
			err := New(Config{Cluster: "kind", SourceID: "test", FlushInterval: time.Hour}, st).Run(context.Background(), replay{creates("late", base)})
			if !errors.Is(err, tc.err) || (err == nil) != (tc.err == nil) || !slices.Equal(st.calls, tc.calls) {
				t.Errorf("run: %v after %q, want %v after %q", err, st.calls, tc.err, tc.calls)
			}
			if want := map[bool]int64{true: 1, false: 0}[tc.err == nil]; st.counted != want || int64(len(st.stored)) != want {
				t.Errorf("%d events counted and births %v, want %d of each", st.counted, st.stored, want)
			}
		})
	}
}

// A database that takes no births costs no count. It is asked once a minute,
// the log says why once, and it gets all of them once it takes them.
func TestDatabaseWithoutTheGrantForBirths(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		began, granted := time.Now(), 150*time.Second
		var asked []time.Duration
		st := &memory{births: func(int) error {
			asked = append(asked, time.Since(began).Round(time.Second))
			if time.Since(began) < granted {
				return errGrant{}
			}
			return nil
		}}
		var logged []string
		cfg := Config{Cluster: "prod", SourceID: "test", FlushInterval: 10 * time.Second,
			Logf: func(format string, args ...any) { logged = append(logged, fmt.Sprintf(format, args...)) }}
		const minutes = 5
		err := New(cfg, st).Run(t.Context(), steps(func(emit func(...*auditv1.Event)) {
			time.Sleep(time.Second)
			for i := range minutes * 60 {
				emit(creates(fmt.Sprintf("sa-%d", i/60), base.Add(time.Duration(i)*time.Second)))
				time.Sleep(time.Second)
			}
		}))
		if err != nil {
			t.Fatal(err)
		}
		if st.counted != minutes*60 {
			t.Errorf("%d events counted, want %d", st.counted, minutes*60)
		}
		want := map[string]time.Time{}
		for i := range minutes {
			want[fmt.Sprintf("demo/sa-%d", i)] = base.Add(time.Duration(i*60+59) * time.Second)
		}
		if !maps.Equal(st.stored, want) {
			t.Errorf("births %v, want %v", st.stored, want)
		}
		if first := []time.Duration{10 * time.Second, 70 * time.Second, 130 * time.Second, 190 * time.Second, 200 * time.Second}; len(asked) < 5 || !slices.Equal(asked[:5], first) {
			t.Errorf("asked at %v, want %v first", asked, first)
		}
		if want := []string{
			`the creation of ServiceAccounts in cluster "prod" is not stored, so a grant to a new one can read Unused: permission denied`,
			`the creation of ServiceAccounts in cluster "prod" is stored from here on`,
		}; !slices.Equal(slices.DeleteFunc(logged, func(l string) bool { return !strings.Contains(l, "ServiceAccounts") }), want) {
			t.Errorf("logged %q, want %q", logged, want)
		}
	})
}

// While the database takes no births the collector keeps maxBirths of them, the
// first ones, and goes on moving their times. Otherwise it keeps every one.
func TestBirthsKeptInMemoryAreBounded(t *testing.T) {
	for _, refused := range []bool{true, false} {
		st := &memory{births: func(n int) error {
			if refused && n == 0 {
				return errGrant{}
			}
			return nil
		}}
		c := New(Config{Cluster: "kind", SourceID: "test", FlushInterval: time.Hour}, st)
		err := c.Run(context.Background(), steps(func(emit func(...*auditv1.Event)) {
			emit(creates("sa-0", base))
			c.Flush(context.Background())
			for i := range maxBirths + 10 {
				emit(creates(fmt.Sprintf("sa-%d", i), base.Add(time.Hour)))
			}
			emit(creates("sa-1", base.Add(2*time.Hour)))
			c.mu.Lock()
			c.birthsTried = time.Time{}
			c.mu.Unlock()
		}))
		if err != nil {
			t.Fatal(err)
		}
		if want := map[bool]int{true: maxBirths, false: maxBirths + 10}[refused]; len(st.stored) != want {
			t.Errorf("refused %v: %d births, want %d", refused, len(st.stored), want)
		}
		if got := st.stored["demo/sa-1"]; !got.Equal(base.Add(2 * time.Hour)) {
			t.Errorf("refused %v: sa-1 was created at %v, want the later time", refused, got)
		}
	}
}
