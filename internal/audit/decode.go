package audit

import (
	"bytes"
	"encoding/json"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	auditv1 "k8s.io/apiserver/pkg/apis/audit/v1"
)

// TruncatedAnnotation marks an event rebuilt from a log line the log service
// cut short. Decode sets it; the collector counts such events in the window.
const TruncatedAnnotation = "kuberbacguard.io/truncated"

// skipped takes the place of a request or response body: the decoder scans
// it to find its end and keeps nothing.
type skipped struct{}

func (*skipped) UnmarshalJSON([]byte) error { return nil }

// eventWithoutBodies decodes an Event without holding requestObject or
// responseObject, which managed providers log for many requests. The outer
// fields shadow the embedded ones of the same name.
type eventWithoutBodies struct {
	auditv1.Event
	RequestObject  skipped `json:"requestObject"`
	ResponseObject skipped `json:"responseObject"`
}

// Outcome of Decode.
type Decoded uint8

const (
	// Malformed lines are neither an event nor a salvageable part of one.
	Malformed Decoded = iota
	Whole
	// Truncated lines lost their end, the authorizer's decision with it, but
	// kept the user, verb and object. They are counted as allowed: a request
	// whose body was long enough to be cut was decoded after authorization.
	Truncated
)

// Decode reads one audit event from a log line without its bodies. A line
// cut short is salvaged when the fields before the cut name the user, the
// verb and the object: the event is then marked allowed and truncated, and
// stamped with at, the log record's own time, if the line lost its
// timestamps.
func Decode(line []byte, at time.Time) (*auditv1.Event, Decoded) {
	var e eventWithoutBodies
	if json.Unmarshal(line, &e) == nil {
		return &e.Event, Whole
	}
	ev, ok := salvage(line)
	if !ok {
		return nil, Malformed
	}
	ev.Annotations = map[string]string{decisionAnnotation: decisionAllow, TruncatedAnnotation: "true"}
	if ev.RequestReceivedTimestamp.IsZero() && ev.StageTimestamp.IsZero() {
		ev.StageTimestamp = metav1.NewMicroTime(at)
	}
	if ev.Stage == "" {
		ev.Stage = auditv1.StageResponseComplete
	}
	return ev, Truncated
}

// salvage keeps every top-level field of a cut line that decodes whole.
// Event fields are written in a fixed order, user, verb and objectRef before
// the bodies, the timestamps and the annotations.
func salvage(line []byte) (*auditv1.Event, bool) {
	dec := json.NewDecoder(bytes.NewReader(line))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, false
	}
	whole := map[string]json.RawMessage{}
	for {
		t, err := dec.Token()
		if err != nil {
			break
		}
		key, ok := t.(string)
		if !ok {
			break
		}
		if key == "requestObject" || key == "responseObject" {
			if dec.Decode(&skipped{}) != nil {
				break
			}
			continue
		}
		var v json.RawMessage
		if dec.Decode(&v) != nil {
			break
		}
		whole[key] = v
	}
	kept, _ := json.Marshal(whole)
	var e eventWithoutBodies
	if json.Unmarshal(kept, &e) != nil {
		return nil, false
	}
	ev := &e.Event
	if ev.User.Username == "" || ev.Verb == "" || ev.ObjectRef == nil || ev.ObjectRef.Resource == "" {
		return nil, false
	}
	return ev, true
}
