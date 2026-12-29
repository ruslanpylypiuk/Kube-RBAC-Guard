package audit

import (
	"net/http"
	"net/url"
	"strings"

	"k8s.io/apimachinery/pkg/util/validation"
	auditv1 "k8s.io/apiserver/pkg/apis/audit/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

// Born returns the ServiceAccount that ev says was created, or may have been,
// at the time ev was written. A grant is dated by it, so that of a doubt it
// says yes: a date too late leaves a permission in doubt, and one too early
// reads Unused what nobody had the time to use.
//
// Every token a kubelet or a controller asks for is a create too, of the
// subresource token under the ServiceAccount's name, and creates none.
func Born(ev *auditv1.Event) (sa rbac.Subject, ok bool) {
	ref := ev.ObjectRef
	if ref == nil || ref.Resource != "serviceaccounts" || ref.APIGroup != "" || ref.Subresource != "" ||
		ev.Stage == auditv1.StageRequestReceived || ev.Annotations[DecisionAnnotation] == decisionForbid {
		return sa, false
	}
	code := int32(0) // not known, as in a line cut short
	if ev.ResponseStatus != nil {
		code = ev.ResponseStatus.Code
	}
	switch ev.Verb {
	case "create":
		// after a 5xx the object may be there all the same
		ok = code == 0 || code/100 == 2 || code/100 == 5
	case "patch":
		// a server-side apply of one that was missing
		ok = code == 0 || code == http.StatusCreated
	}
	if !ok || dryRun(ev.RequestURI) {
		return sa, false
	}
	// A generated name is not in the event. One that the API takes for no
	// object comes from no API server.
	if len(validation.IsDNS1123Label(ref.Namespace)) > 0 || len(validation.IsDNS1123Subdomain(ref.Name)) > 0 {
		return sa, false
	}
	return rbac.Subject{Kind: rbac.KindServiceAccount, Namespace: ref.Namespace, Name: ref.Name}, true
}

func dryRun(requestURI string) bool {
	_, query, _ := strings.Cut(requestURI, "?")
	values, _ := url.ParseQuery(query)
	return values.Has("dryRun")
}
