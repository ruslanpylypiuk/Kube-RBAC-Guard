// Package audit turns API server audit events into AccessKeys. Every rule
// here is a data table or a pure function; the only state is the bounded set
// of in-flight request IDs used to count each request once.
package audit

import (
	"container/list"
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	auditv1 "k8s.io/apiserver/pkg/apis/audit/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

const (
	// DecisionAnnotation carries the authorizer's decision on every event
	// the API server logs. Without it an event credits no one.
	DecisionAnnotation = "authorization.k8s.io/decision"
	decisionAllow      = "allow"
	decisionForbid     = "forbid"
	authnGroup         = "authentication.k8s.io"
)

// Outcome classifies one event for the window counters.
type Outcome uint8

const (
	// Ignored events are at the RequestReceived stage: the request is
	// counted at a later stage.
	Ignored Outcome = iota
	// Undecided events carry no authorizer decision, or no stage at which a
	// request is counted. They credit no one.
	Undecided
	// Unauthenticated events are requests that failed authentication. They
	// never reach the authorizer, so they carry no decision and used no
	// permission.
	Unauthenticated
	// Duplicate is a later stage of a request already counted.
	Duplicate
	// Denied requests used no grant. Their impersonation checks still count.
	Denied
	Counted
)

// Access is one AccessKey an event produced, with the requester's groups and
// the time the request was received.
type Access struct {
	Key    rbac.AccessKey
	Groups []string
	Time   time.Time
}

// KeepNameFunc decides whether objectRef.name is part of the key.
type KeepNameFunc func(apiGroup, resource, subresource string) bool

// impliedChecks are second authorizations that are never logged when they
// succeed. An observed access on the left also counts as the verb on the right.
var impliedChecks = []struct {
	Verb, APIGroup, Resource, Subresource string
	Implies                               string
}{
	{"get", "", "pods", "exec", "create"},
	{"get", "", "pods", "attach", "create"},
	{"get", "", "pods", "portforward", "create"},
}

// createdObject reports whether a patch or update may have created its
// object. Server-side apply, and an update of a type that allows it, create a
// missing object after a second check for `create`, which is never logged.
// Code 201 is the only trace; an event that lost its code may have been one.
func createdObject(ev *auditv1.Event) bool {
	if ev.Verb != "patch" && ev.Verb != "update" {
		return false
	}
	return ev.ResponseStatus == nil || ev.ResponseStatus.Code == 0 || ev.ResponseStatus.Code == http.StatusCreated
}

// ParseUser maps an authenticated username to a subject:
// system:serviceaccount:<ns>:<name> is a ServiceAccount, anything else a User.
func ParseUser(username string) rbac.Subject {
	if rest, ok := strings.CutPrefix(username, "system:serviceaccount:"); ok {
		ns, name, ok := strings.Cut(rest, ":")
		if ok && ns != "" && name != "" && !strings.Contains(name, ":") {
			return rbac.Subject{Kind: rbac.KindServiceAccount, Namespace: ns, Name: name}
		}
	}
	return rbac.Subject{Kind: rbac.KindUser, Name: username}
}

// Text returns s when it is valid UTF-8 and holds no NUL. Otherwise each NUL
// and each byte that is not valid UTF-8 becomes %XX. A key is text, so every
// store can hold it and every report prints it as it was stored. A key that
// prints correctly is never changed.
func Text(s string) string {
	if isText(s) {
		return s
	}
	const hex = "0123456789ABCDEF"
	b := make([]byte, 0, len(s)+8)
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == 0 || r == utf8.RuneError && size == 1 {
			b = append(b, '%', hex[s[i]>>4], hex[s[i]&0xf])
			i++
			continue
		}
		b = append(b, s[i:i+size]...)
		i += size
	}
	return string(b)
}

// isText reports whether s is valid UTF-8 with no NUL. Keys are nearly
// always ASCII, so eight bytes at a time are first checked for a NUL or a
// byte of 0x80 or above. The subtraction borrows only out of a zero byte, so
// it marks a word that holds neither.
func isText(s string) bool {
	const lo, hi = 0x0101010101010101, 0x8080808080808080
	i := 0
	for ; i+8 <= len(s); i += 8 {
		x := uint64(s[i]) | uint64(s[i+1])<<8 | uint64(s[i+2])<<16 | uint64(s[i+3])<<24 |
			uint64(s[i+4])<<32 | uint64(s[i+5])<<40 | uint64(s[i+6])<<48 | uint64(s[i+7])<<56
		if ((x-lo)|x)&hi != 0 {
			return utf8.ValidString(s[i:]) && strings.IndexByte(s[i:], 0) < 0
		}
	}
	for ; i < len(s); i++ {
		if c := s[i]; c == 0 || c >= utf8.RuneSelf {
			return utf8.ValidString(s[i:]) && strings.IndexByte(s[i:], 0) < 0
		}
	}
	return true
}

// textKey applies Text to every string of k that comes from an event. The
// cluster comes from a flag.
func textKey(k *rbac.AccessKey) {
	for _, f := range [...]*string{&k.Subject.Name, &k.Subject.Namespace, &k.Verb, &k.APIGroup, &k.Resource,
		&k.Subresource, &k.Namespace, &k.Name, &k.NonResourceURL} {
		if !isText(*f) {
			*f = Text(*f)
		}
	}
}

// textGroups returns groups, or a copy with Text applied when one is not text.
func textGroups(groups []string) []string {
	if !slices.ContainsFunc(groups, func(g string) bool { return !isText(g) }) {
		return groups
	}
	out := make([]string, len(groups))
	for i, g := range groups {
		out[i] = Text(g)
	}
	return out
}

// NonResourcePath strips the query string from a request URI and decodes it,
// as the authorizer matches it. Accesses makes the result text.
func NonResourcePath(requestURI string) string {
	if u, err := url.ParseRequestURI(requestURI); err == nil && u.Path != "" {
		return u.Path
	}
	p, _, _ := strings.Cut(requestURI, "?")
	if decoded, err := url.PathUnescape(p); err == nil {
		p = decoded
	}
	if p == "" {
		return "/"
	}
	return p
}

// Accesses converts one event into accesses without deduplication: the
// request itself when the authorizer allowed it (plus implied checks), and
// the impersonator's impersonation checks whenever impersonation succeeded.
// Every string of every key, and every group, is Text.
func Accesses(cluster string, ev *auditv1.Event, keepName KeepNameFunc) []Access {
	out := accesses(cluster, ev, keepName)
	whole := eventText(ev)
	for i := range out {
		if !whole || !isText(out[i].Key.NonResourceURL) {
			textKey(&out[i].Key)
			out[i].Groups = textGroups(out[i].Groups)
		}
	}
	return out
}

// eventText reports whether every string of ev that keys and groups are made
// of is text. The path is decoded, so each key's own is checked.
func eventText(ev *auditv1.Event) bool {
	all := func(list []string) bool { return !slices.ContainsFunc(list, func(s string) bool { return !isText(s) }) }
	if !isText(ev.User.Username) || !isText(ev.Verb) || !all(ev.User.Groups) {
		return false
	}
	if r := ev.ObjectRef; r != nil && !all([]string{r.APIGroup, r.Resource, r.Subresource, r.Namespace, r.Name}) {
		return false
	}
	if m := ev.AuthenticationMetadata; m != nil && !isText(m.ImpersonationConstraint) {
		return false
	}
	if u := ev.ImpersonatedUser; u != nil {
		if !isText(u.Username) || !isText(u.UID) || !all(u.Groups) {
			return false
		}
		for k, v := range u.Extra {
			if !isText(k) || !all(v) {
				return false
			}
		}
	}
	return true
}

func accesses(cluster string, ev *auditv1.Event, keepName KeepNameFunc) []Access {
	at := ev.RequestReceivedTimestamp.Time
	if at.IsZero() {
		at = ev.StageTimestamp.Time
	}
	at = at.UTC()
	if keepName == nil {
		keepName = func(string, string, string) bool { return false }
	}

	requester, groups := ev.User, ev.User.Groups
	if ev.ImpersonatedUser != nil {
		requester, groups = *ev.ImpersonatedUser, ev.ImpersonatedUser.Groups
	}
	subject := ParseUser(requester.Username)
	request := requestKey(cluster, subject, ev, keepName)

	var out []Access
	if ev.Annotations[DecisionAnnotation] == decisionAllow {
		out = append(out, Access{Key: request, Groups: groups, Time: at})
		for _, ic := range impliedChecks {
			if request.NonResourceURL == "" && request.Verb == ic.Verb && request.APIGroup == ic.APIGroup &&
				request.Resource == ic.Resource && request.Subresource == ic.Subresource {
				implied := request
				implied.Verb = ic.Implies
				out = append(out, Access{Key: implied, Groups: groups, Time: at})
			}
		}
		if request.NonResourceURL == "" && createdObject(ev) {
			implied := request
			implied.Verb = "create"
			out = append(out, Access{Key: implied, Groups: groups, Time: at})
		}
	}
	if ev.ImpersonatedUser != nil {
		out = append(out, impersonation(cluster, ev, request, keepName, at)...)
	}
	return out
}

func requestKey(cluster string, subject rbac.Subject, ev *auditv1.Event, keepName KeepNameFunc) rbac.AccessKey {
	k := rbac.AccessKey{Cluster: cluster, Subject: subject, Verb: ev.Verb}
	if ref := ev.ObjectRef; ref != nil && ref.Resource != "" {
		k.APIGroup, k.Resource, k.Subresource, k.Namespace = ref.APIGroup, ref.Resource, ref.Subresource, ref.Namespace
		// A create is authorized with no name; the API server copies the
		// name from the body into the event afterwards. A subresource, such
		// as pods/eviction, is created under an object named in the URL.
		if keepName(k.APIGroup, k.Resource, k.Subresource) && (ev.Verb != "create" || ref.Subresource != "") {
			k.Name = ref.Name
		}
		return k
	}
	k.NonResourceURL = NonResourcePath(ev.RequestURI)
	return k
}

// impersonation credits the impersonator with one `impersonate` access per
// impersonated attribute. When the API server used constrained impersonation
// it also credits the constraint verb on the same attributes and
// impersonate-on:<mode>:<verb> on the request itself.
func impersonation(cluster string, ev *auditv1.Event, request rbac.AccessKey, keepName KeepNameFunc, at time.Time) []Access {
	impersonator := ParseUser(ev.User.Username)
	target := ev.ImpersonatedUser
	constraint := ""
	if ev.AuthenticationMetadata != nil && strings.HasPrefix(ev.AuthenticationMetadata.ImpersonationConstraint, "impersonate:") {
		constraint = ev.AuthenticationMetadata.ImpersonationConstraint
	}

	var keys []rbac.AccessKey
	check := func(verb, apiGroup, resource, subresource, namespace, name string) {
		k := rbac.AccessKey{Cluster: cluster, Subject: impersonator, Verb: verb, APIGroup: apiGroup,
			Resource: resource, Subresource: subresource, Namespace: namespace}
		if keepName(apiGroup, resource, subresource) {
			k.Name = name
		}
		keys = append(keys, k)
	}
	// attr credits both verbs. Only the constraint is checked when there is
	// one, and always in authentication.k8s.io.
	attr := func(apiGroup, resource, subresource, namespace, name string) {
		check("impersonate", apiGroup, resource, subresource, namespace, name)
		if constraint != "" {
			check(constraint, authnGroup, resource, subresource, namespace, name)
		}
	}
	if s := ParseUser(target.Username); s.Kind == rbac.KindServiceAccount {
		attr("", "serviceaccounts", "", s.Namespace, s.Name)
	} else if node, ok := strings.CutPrefix(target.Username, "system:node:"); ok && constraint != "" {
		check("impersonate", "", "users", "", "", target.Username)
		check(constraint, authnGroup, "nodes", "", "", node)
	} else {
		attr("", "users", "", "", target.Username)
	}
	for _, g := range target.Groups {
		attr("", "groups", "", "", g)
	}
	if target.UID != "" {
		attr(authnGroup, "uids", "", "", target.UID)
	}
	for _, key := range slices.Sorted(maps.Keys(target.Extra)) {
		for _, v := range target.Extra[key] {
			attr(authnGroup, "userextras", key, "", v)
		}
	}
	if mode, ok := strings.CutPrefix(constraint, "impersonate:"); ok && mode != "" {
		on := request
		on.Subject = impersonator
		on.Verb = "impersonate-on:" + mode + ":" + request.Verb
		keys = append(keys, on)
	}

	out := make([]Access, len(keys))
	for i, k := range keys {
		out[i] = Access{Key: k, Groups: ev.User.Groups, Time: at}
	}
	return out
}

// RequestID identifies the request an event belongs to. The API server takes
// auditID from the client's Audit-ID header verbatim, so distinct requests can
// share one; the identity adds what every stage of one request repeats: when
// it was received, by whom, the verb and the URI. It is empty when the event
// has no auditID. The fields are hashed to keep the pending set, which is
// saved in the cursor, small.
func RequestID(ev *auditv1.Event) string {
	if ev.AuditID == "" {
		return ""
	}
	impersonated := ""
	if ev.ImpersonatedUser != nil {
		impersonated = ev.ImpersonatedUser.Username
	}
	h := sha256.New()
	for _, f := range []string{
		ev.RequestReceivedTimestamp.UTC().Format(time.RFC3339Nano), ev.User.Username, impersonated, ev.Verb, ev.RequestURI,
	} {
		h.Write([]byte(f))
		h.Write([]byte{0})
	}
	return string(ev.AuditID) + "/" + hex.EncodeToString(h.Sum(nil)[:12])
}

// Normalizer counts each request once. Watch, exec, log and proxy requests
// emit ResponseStarted and ResponseComplete for one request; open watches
// emit only ResponseStarted. A request is counted at its first counted stage,
// and its RequestID stays pending until a later stage arrives.
type Normalizer struct {
	cluster  string
	keepName KeepNameFunc
	pending  *idSet
}

// DefaultPendingCapacity bounds the in-flight request set. Eviction can only
// double-count a request, never drop one.
const DefaultPendingCapacity = 65536

func NewNormalizer(cluster string, keepName KeepNameFunc, pending []string, capacity int) *Normalizer {
	if capacity <= 0 {
		capacity = DefaultPendingCapacity
	}
	n := &Normalizer{cluster: cluster, keepName: keepName, pending: newIDSet(capacity)}
	for _, id := range pending {
		n.pending.add(id)
	}
	return n
}

// unauthenticated reports whether an event is a request that failed
// authentication. The API server logs one at ResponseStarted, with code 401,
// no user and no decision: it is written by the failed-authentication
// handler, before any authorizer runs. It is never in flight, so it is
// classified before the pending set sees it.
func unauthenticated(ev *auditv1.Event) bool {
	_, decided := ev.Annotations[DecisionAnnotation]
	return !decided && ev.User.Username == "" && ev.ResponseStatus != nil && ev.ResponseStatus.Code == http.StatusUnauthorized
}

// Normalize classifies an event and returns the accesses it contributes.
func (n *Normalizer) Normalize(ev *auditv1.Event) (Outcome, []Access) {
	if unauthenticated(ev) {
		return Unauthenticated, nil
	}
	id := RequestID(ev)
	switch {
	case id == "" && (ev.Stage == auditv1.StageResponseStarted || ev.Stage == auditv1.StageResponseComplete || ev.Stage == auditv1.StagePanic):
		// Without an ID the stages cannot be paired; counting twice is safe, skipping is not.
	case ev.Stage == auditv1.StageResponseStarted:
		if n.pending.has(id) {
			return Duplicate, nil
		}
		n.pending.add(id)
	case ev.Stage == auditv1.StageResponseComplete || ev.Stage == auditv1.StagePanic:
		if n.pending.remove(id) {
			return Duplicate, nil
		}
	case ev.Stage == auditv1.StageRequestReceived:
		return Ignored, nil
	default:
		return Undecided, nil
	}

	accesses := Accesses(n.cluster, ev, n.keepName)
	switch ev.Annotations[DecisionAnnotation] {
	case decisionAllow:
		return Counted, accesses
	case decisionForbid:
		return Denied, accesses
	}
	return Undecided, accesses
}

// Pending returns the in-flight RequestIDs, oldest first, for the cursor.
func (n *Normalizer) Pending() []string { return n.pending.items() }

type idSet struct {
	capacity int
	order    *list.List
	index    map[string]*list.Element
}

func newIDSet(capacity int) *idSet {
	return &idSet{capacity: capacity, order: list.New(), index: map[string]*list.Element{}}
}

func (s *idSet) has(id string) bool { _, ok := s.index[id]; return ok }

func (s *idSet) add(id string) {
	if s.has(id) {
		return
	}
	if s.order.Len() >= s.capacity {
		oldest := s.order.Front()
		s.order.Remove(oldest)
		delete(s.index, oldest.Value.(string))
	}
	s.index[id] = s.order.PushBack(id)
}

func (s *idSet) remove(id string) bool {
	e, ok := s.index[id]
	if ok {
		s.order.Remove(e)
		delete(s.index, id)
	}
	return ok
}

func (s *idSet) items() []string {
	out := make([]string, 0, s.order.Len())
	for e := s.order.Front(); e != nil; e = e.Next() {
		out = append(out, e.Value.(string))
	}
	return out
}
