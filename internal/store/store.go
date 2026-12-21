package store

import "errors"

// ErrNoSchema is what a read of a database whose schema no collector has
// created yet matches with errors.Is. The collector creates the file a moment
// before the schema.
var ErrNoSchema = errors.New("the database has no schema yet")
