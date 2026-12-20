package audit

import (
	"strings"
	"testing"
	"time"

	auditv1 "k8s.io/apiserver/pkg/apis/audit/v1"
)

// An EKS audit line at RequestResponse level: the policy logs bodies for
// writes to the known API groups. Field order is the Event's.
const eksCreate = `{"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"RequestResponse","auditID":"5d3c1d0e-0000-4000-8000-000000000001",` +
	`"stage":"ResponseComplete","requestURI":"/apis/apps/v1/namespaces/demo/deployments?fieldManager=kubectl-client-side-apply",` +
	`"verb":"create","user":{"username":"arn:aws:sts::111122223333:assumed-role/Deployer/ci-run-42",` +
	`"uid":"aws-iam-authenticator:111122223333:AROAEXAMPLEROLEID0000","groups":["deployers","system:authenticated"],` +
	`"extra":{"accessKeyId":["ASIAEXAMPLEKEYID0000"],"arn":["arn:aws:sts::111122223333:assumed-role/Deployer/ci-run-42"],` +
	`"canonicalArn":["arn:aws:iam::111122223333:role/Deployer"],"sessionName":["ci-run-42"]}},` +
	`"sourceIPs":["192.0.2.10"],"userAgent":"kubectl/v1.37.0 (linux/amd64) kubernetes/0000000",` +
	`"objectRef":{"resource":"deployments","namespace":"demo","name":"web","apiGroup":"apps","apiVersion":"v1"},` +
	`"responseStatus":{"metadata":{},"code":201},` +
	`"requestObject":{"kind":"Deployment","apiVersion":"apps/v1","metadata":{"name":"web","annotations":{"note":"BODY"}},"spec":{"replicas":2}},` +
	`"responseObject":{"kind":"Deployment","apiVersion":"apps/v1","metadata":{"name":"web","uid":"0000"},"spec":{"replicas":2}},` +
	`"requestReceivedTimestamp":"2026-12-14T10:00:00.100000Z","stageTimestamp":"2026-12-14T10:00:00.250000Z",` +
	`"annotations":{"authorization.k8s.io/decision":"allow","authorization.k8s.io/reason":"RBAC: allowed by ClusterRoleBinding \"deployers\""}}`

func TestDecode(t *testing.T) {
	at := time.Date(2026, 12, 14, 10, 0, 1, 0, time.UTC)
	cut := func(after string) string { i := strings.Index(eksCreate, after); return eksCreate[:i+len(after)] }
	for _, tc := range []struct {
		name     string
		line     string
		want     Decoded
		stamp    time.Time // the event's time: received, else stage
		status   int32
		decision string
	}{
		{"whole line with bodies", eksCreate, Whole, time.Date(2026, 12, 14, 10, 0, 0, 100000000, time.UTC), 201, "allow"},
		{"cut inside the request body", cut(`"note":"BO`), Truncated, at, 201, "allow"},
		{"cut right after objectRef", cut(`"apiVersion":"v1"},`), Truncated, at, 0, "allow"},
		{"cut inside annotations keeps the timestamps", cut(`"authorization.k8s.`), Truncated, time.Date(2026, 12, 14, 10, 0, 0, 100000000, time.UTC), 201, "allow"},
		{"cut inside objectRef", cut(`"namespace":"de`), Malformed, time.Time{}, 0, ""},
		{"cut inside user", cut(`"groups":["deploy`), Malformed, time.Time{}, 0, ""},
		{"not JSON", "kube-apiserver: something else", Malformed, time.Time{}, 0, ""},
		{"a cut-off line with a marker after the cut", cut(`"note":"BO`) + `...[TRUNCATED]`, Truncated, at, 201, "allow"},
		{"a cut line without a stage counts as complete", strings.Replace(cut(`"note":"BO`), `"stage":"ResponseComplete",`, "", 1), Truncated, at, 201, "allow"},
		{"a whole line with a field of the wrong type", strings.Replace(eksCreate, `"level":"RequestResponse"`, `"level":5`, 1), Malformed, time.Time{}, 0, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ev, got := Decode([]byte(tc.line), at)
			if got != tc.want {
				t.Fatalf("Decode = %v, want %v", got, tc.want)
			}
			if got == Malformed {
				if ev != nil {
					t.Fatalf("malformed line gave event %+v", ev)
				}
				return
			}
			when := ev.RequestReceivedTimestamp.Time
			if when.IsZero() {
				when = ev.StageTimestamp.Time
			}
			if !when.Equal(tc.stamp) {
				t.Errorf("time = %s, want %s", when, tc.stamp)
			}
			var status int32
			if ev.ResponseStatus != nil {
				status = ev.ResponseStatus.Code
			}
			if status != tc.status || ev.Annotations[DecisionAnnotation] != tc.decision {
				t.Errorf("status %d decision %q, want %d %q", status, ev.Annotations[DecisionAnnotation], tc.status, tc.decision)
			}
			if ev.RequestObject != nil || ev.ResponseObject != nil {
				t.Error("a body was kept")
			}
			if (ev.Annotations[TruncatedAnnotation] != "") != (got == Truncated) {
				t.Errorf("truncated annotation %q on a %v line", ev.Annotations[TruncatedAnnotation], got)
			}
			if ev.User.Username != "arn:aws:sts::111122223333:assumed-role/Deployer/ci-run-42" || ev.Verb != "create" ||
				ev.ObjectRef.Resource != "deployments" || ev.ObjectRef.Namespace != "demo" || ev.ObjectRef.APIGroup != "apps" {
				t.Errorf("request = %s %s %+v", ev.User.Username, ev.Verb, ev.ObjectRef)
			}
			if ev.Stage != auditv1.StageResponseComplete {
				t.Errorf("stage = %q", ev.Stage)
			}
		})
	}
}

// A salvaged line counts as an allowed request of its user, so its grant
// reads Used: the false Unused this prevents hits the largest writes on
// every run.
func TestTruncatedLineCounts(t *testing.T) {
	ev, got := Decode([]byte(eksCreate[:strings.Index(eksCreate, `"requestObject"`)+30]), time.Unix(0, 0))
	if got != Truncated {
		t.Fatalf("Decode = %v", got)
	}
	n := NewNormalizer("eks", nil, nil, 0)
	outcome, accesses := n.Normalize(ev)
	if outcome != Counted || len(accesses) != 1 || accesses[0].Key.Verb != "create" || accesses[0].Key.Resource != "deployments" ||
		accesses[0].Key.Subject.Name != "arn:aws:sts::111122223333:assumed-role/Deployer/ci-run-42" {
		t.Fatalf("outcome %v accesses %+v", outcome, accesses)
	}
}
