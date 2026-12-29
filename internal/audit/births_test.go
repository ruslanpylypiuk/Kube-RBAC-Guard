package audit

import (
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	auditv1 "k8s.io/apiserver/pkg/apis/audit/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

func TestBorn(t *testing.T) {
	const under = "/api/v1/namespaces/demo/serviceaccounts"
	for name, tc := range map[string]struct {
		verb string
		code int32
		// change makes the event another than a request for demo/late that
		// completed with code.
		change func(ev *auditv1.Event)
		want   bool
	}{
		"created":                           {verb: "create", code: 201, want: true},
		"created with a 200":                {verb: "create", code: 200, want: true},
		"applied when it was missing":       {verb: "patch", code: 201, want: true},
		"a create that answered 500":        {verb: "create", code: 500, want: true},
		"a create that answered 504":        {verb: "create", code: 504, want: true},
		"a create with no code":             {verb: "create", want: true},
		"a create with no status":           {verb: "create", change: func(ev *auditv1.Event) { ev.ResponseStatus = nil }, want: true},
		"an apply with no code":             {verb: "patch", want: true},
		"a create that panicked":            {verb: "create", code: 500, change: func(ev *auditv1.Event) { ev.Stage = auditv1.StagePanic }, want: true},
		"created by a field manager":        {verb: "create", code: 201, change: func(ev *auditv1.Event) { ev.RequestURI = under + "?fieldManager=dryRun" }, want: true},
		"no decision":                       {verb: "create", code: 201, change: func(ev *auditv1.Event) { ev.Annotations = nil }, want: true},
		"a name with a dot":                 {verb: "create", code: 201, change: func(ev *auditv1.Event) { ev.ObjectRef.Name = "late.v1" }, want: true},
		"labelled":                          {verb: "patch", code: 200},
		"an apply that answered 500":        {verb: "patch", code: 500},
		"updated":                           {verb: "update", code: 200},
		"an update with no code":            {verb: "update"},
		"deleted":                           {verb: "delete", code: 200},
		"read":                              {verb: "get", code: 200},
		"there already":                     {verb: "create", code: 409},
		"refused by the quota":              {verb: "create", code: 403},
		"forbidden with no code":            {verb: "create", change: func(ev *auditv1.Event) { ev.Annotations[DecisionAnnotation] = decisionForbid }},
		"a token":                           {verb: "create", code: 201, change: func(ev *auditv1.Event) { ev.ObjectRef.Subresource = "token" }},
		"a dry run":                         {verb: "create", code: 201, change: func(ev *auditv1.Event) { ev.RequestURI = under + "?dryRun=All&fieldManager=kubectl-create" }},
		"a dry run of an apply":             {verb: "patch", code: 201, change: func(ev *auditv1.Event) { ev.RequestURI = under + "/late?fieldManager=x&dryRun=All&force=false" }},
		"received and not answered":         {verb: "create", change: func(ev *auditv1.Event) { ev.Stage, ev.ResponseStatus = auditv1.StageRequestReceived, nil }},
		"a generated name":                  {verb: "create", code: 201, change: func(ev *auditv1.Event) { ev.ObjectRef.Name = "" }},
		"no namespace":                      {verb: "create", code: 201, change: func(ev *auditv1.Event) { ev.ObjectRef.Namespace = "" }},
		"a name of no object":               {verb: "create", code: 201, change: func(ev *auditv1.Event) { ev.ObjectRef.Name = "a\x00b" }},
		"a name too long for an object":     {verb: "create", code: 201, change: func(ev *auditv1.Event) { ev.ObjectRef.Name = strings.Repeat("a", 254) }},
		"a namespace of no object":          {verb: "create", code: 201, change: func(ev *auditv1.Event) { ev.ObjectRef.Namespace = "a/b" }},
		"another resource":                  {verb: "create", code: 201, change: func(ev *auditv1.Event) { ev.ObjectRef.Resource = "secrets" }},
		"serviceaccounts of another group":  {verb: "create", code: 201, change: func(ev *auditv1.Event) { ev.ObjectRef.APIGroup = "example.com" }},
		"a request for no object":           {verb: "create", code: 201, change: func(ev *auditv1.Event) { ev.ObjectRef = nil }},
		"a delete of them all with no code": {verb: "deletecollection"},
	} {
		t.Run(name, func(t *testing.T) {
			ev := &auditv1.Event{Stage: auditv1.StageResponseComplete, Verb: tc.verb, RequestURI: under,
				ObjectRef:      &auditv1.ObjectReference{Resource: "serviceaccounts", Namespace: "demo", Name: "late", APIVersion: "v1"},
				ResponseStatus: &metav1.Status{Code: tc.code}, Annotations: map[string]string{DecisionAnnotation: decisionAllow}}
			if tc.change != nil {
				tc.change(ev)
			}
			want := rbac.Subject{}
			if tc.want {
				want = rbac.Subject{Kind: rbac.KindServiceAccount, Namespace: ev.ObjectRef.Namespace, Name: ev.ObjectRef.Name}
			}
			if got, ok := Born(ev); ok != tc.want || got != want {
				t.Errorf("born %v %t, want %v %t", got, ok, want, tc.want)
			}
		})
	}
}
