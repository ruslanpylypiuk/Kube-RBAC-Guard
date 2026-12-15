package source

import (
	"testing"
	"time"
)

// NewTestCloudWatch serves records from a fake CloudWatch Logs endpoint, in
// pages of 50 with an empty page before each, for the tests of package
// source_test. set moves the provider's clock.
func NewTestCloudWatch(t *testing.T, records []Record) (cw *CloudWatch, set func(time.Time)) {
	f := &fakeCloudWatch{log: &fakeLog{records: records, size: 50, empty: 1}}
	return newCloudWatch(t, f), f.log.set
}
