# Audit sources and cursors

A source gets audit events into the collector. KubeRBACGuard has three: a log file, the audit webhook, and the EKS audit log in CloudWatch Logs. This page explains how each one reads, how it resumes after a restart, and what it records when it could not read part of the log.

The rule behind every choice here is the same. A request the tool did not read looks like a request that was never made, and that is how a false `Unused` starts. So a source may count a request twice, but it must never skip one without recording a gap.

For setup, read the [deployment guide](../deploy.md). This page is about the mechanism.

## The contract

Every source implements `collect.Source` in [`internal/collect/collect.go`](../../internal/collect/collect.go).

```go
type Source interface {
	// Run emits events in order. cursor is the position after ev. Resume starts after from.
	Run(ctx context.Context, from rbac.Cursor, emit func(ev *auditv1.Event, cursor rbac.Cursor) error) error
}
```

Three properties follow from it.

- A source hands over each event together with the position just after it. It never saves that position itself.
- The collector saves the latest cursor in the same transaction as the counts (`Collector.Flush`, then `flush` in [`internal/store/flush.go`](../../internal/store/flush.go)). A stored cursor therefore never points past a request that is not stored, and never before one that is.
- A line or item that does not decode is emitted as a nil event. The collector counts it in `EventsMalformed` and still moves the cursor, so one bad line does not stop the reader or get read again.

A cursor is an `rbac.Cursor` ([`internal/rbac/types.go`](../../internal/rbac/types.go)). It has three fields.

| Field | Holds |
|---|---|
| `Source` | The source ID, such as `file:/var/log/kubernetes/audit.log`. The store keeps one cursor per cluster and source ID |
| `Position` | Bytes that only the source understands |
| `Pending` | The requests whose first stage was read and whose last stage was not. The collector fills it at each flush from `Normalizer.Pending` |

`Pending` exists because one request can produce two countable audit events, at stage `ResponseStarted` and at stage `ResponseComplete`. A long watch can have hours between them. The normalizer counts the request at the first stage it reads and remembers the request ID, so the second stage is a duplicate. Saving that set in the cursor keeps the pairing correct across a restart. The set is bounded at 65,536 IDs (`DefaultPendingCapacity` in [`internal/audit/normalize.go`](../../internal/audit/normalize.go)). When it evicts an ID, the later stage of that request counts again. Eviction can raise a count. It cannot drop a request.

## How a gap is recorded

A gap is a stretch of time for which the log was not read. Sources report gaps to the collector, which stores them in the window (`Collector.RecordGap`). The analysis then decides how much the gaps weaken the verdicts. [The observation window](window.md#gaps) describes the three kinds of gap and what each does.

A source that knows only that something was lost, and not when, reports a gap with a message and no times. `recordGap` then dates it from the last event the collector read to the current time.

## File source

[`internal/source/file.go`](../../internal/source/file.go) tails the API server's audit log file and follows it across rotation. Its source ID is `file:` plus the absolute path.

### Position

The API server rotates its log by renaming `audit.log` to `audit-<timestamp>.log` and creating a new `audit.log`. With compression on, it later rewrites the backup as `audit-<timestamp>.log.gz` under a new inode. A file name is therefore not a stable identity, and neither is an inode alone.

`Position` holds three values.

| Field | Meaning |
|---|---|
| `Inode` | The inode of the file being read |
| `Offset` | Bytes read so far. In a `.gz` backup it counts decompressed bytes |
| `Head` | The first 8 bytes of the SHA-256 of the file's first line, or of its first 1 MiB when the line is longer (`readHead`) |

`Head` does two jobs. It detects an inode that the file system reused for a different file. It also finds the same file again after it was compressed under a new inode (`locate`).

### Read loop

`File.Run` repeats four steps.

1. `drain` reads complete lines from the offset to the end of the file. A trailing line with no newline stays unread until the writer finishes it. In a `.gz` backup, which is written once, it is emitted as a malformed line at once.
2. `next` checks whether the live file is now a different inode. If it is, the log rotated.
3. After a rotation, `Run` drains the old file once more, because the writer may have added lines between the last read and the rename. If an unterminated line is still left, it can never be completed, so `Run` emits it as a malformed line. Then it opens the next file in order, oldest backup first (`candidates`).
4. Without a rotation, `Run` waits for the poll interval, 1 second by default, and starts again. With `--follow=false` it stops here instead.

### Rewrite in place

Some log rotators copy the file and then truncate it, so the inode stays the same and the content changes. If the reader kept its offset, it would skip the start of the new content or read from the middle of a line.

`truncated` detects this in two ways: the file is now shorter than the offset, or its first line no longer hashes to `Head`. The source then records a gap with the message "was truncated or replaced in place after offset N; lines written before that were not read", and starts again from offset 0.

The check runs in two places. `Run` checks after each poll. `drain` checks again after every read that returned bytes and before it emits them. The second check closes a race: a rewrite between the first check and the read would otherwise put new content under the old offset, and the reader would count lines from the wrong place without knowing.

The gap is the honest record of what happened. Lines written to the old content after the last read are gone, and the tool cannot know what they were.

### Resume

`resume` handles each state a restart can find.

| What the restart finds | What the source does |
|---|---|
| No cursor, `--start beginning` (the default) | Reads the rotated backups oldest first, then the live file |
| No cursor, `--start end` | Starts at the end of the last complete line of the live file (`lastLineEnd`) |
| A cursor whose file is still there, under its name or compressed | Opens it at the saved offset |
| A cursor whose file is gone | Records a gap, "the file at the saved position (inode N) is gone; events between it and the live audit.log may be missing", and reads the live file from the start |
| A cursor whose file is now shorter than the offset | Records a gap and reads that file from the start |

The fourth row is the case of a collector that was down for longer than the log's retention. The rotated files it had not read were deleted. The gap says so, and the report shows it.

A `.gz` backup that is empty or cut, as a power loss can leave it, is a gap from the first byte that cannot be decompressed. The source then reads the files after it.

### Reading the same log under a new path

The source ID includes the path. If you mount the log directory somewhere else, the source has a new ID and no cursor, and it would read the whole log again and count every request twice.

`File.Adopt` prevents that. At start, a source with no cursor looks at the cursors saved under other `file:` IDs for the same cluster. If exactly one of them points into a file of this log, by inode or by head, the collector moves that cursor to the new ID (`Collector.adopt` and `Writer.MoveCursor`). If two or more point into it, the source takes none and logs a warning, because it cannot tell which is right.

### One API server

File mode supports one API server. Each API server writes its own log, and every such log has the same source ID on its node. `collect` refuses `--mode file` with a Postgres target for that reason. For a control plane with several API servers, use webhook mode.

## Webhook source

[`internal/source/webhook.go`](../../internal/source/webhook.go) is an HTTP server that receives `audit.k8s.io/v1` `EventList` batches from the API server's audit webhook backend. Its source ID is the constant `webhook`.

### No cursor, and why

The webhook keeps no position. The sender does: the API server retries a batch until it gets a `200`, for a limited time. So the question changes from "where did I stop reading" to "when may I say `200`".

The answer is in `webhookHandler.handle`. It emits the batch's events to the collector, then calls `Commit`, which is `Collector.Flush`. It answers `200` only if that flush committed. `Flush` returns nil only when everything emitted before the call is stored. A batch is therefore never acknowledged and then lost in a crash.

The commit runs with `context.WithoutCancel`. If the API server gives up waiting and closes the connection, the flush still finishes. The events are already in memory, and the retry of the batch must find them committed.

If a flush fails for good, every waiting and later batch gets `500`, the collector stops, and the process exits. The API server retries those batches against the restarted collector.

### Redelivery

A retry sends the same events again. `emitNew` drops an event whose `(request ID, stage)` pair is in a bounded set of recent deliveries (`recent`, 65,536 entries by default). An event is added to the set only after it was emitted, and one mutex covers the check, the emit, and the add for a whole batch. A concurrent redelivery therefore commits after the original events were emitted, never before.

The request ID is `audit.RequestID`: the audit ID plus a hash of the request's received timestamp, user, impersonated user, verb, and URI. The audit ID alone is not enough, because the API server copies it from a client's `Audit-ID` header, so two different requests can carry the same one.

The set lives in memory. A batch that committed just before a crash and is redelivered after the restart counts twice. That raises a count. It cannot create an `Unused`.

### Refused batches

A webhook can also lose events before it reads them. Each case is counted so that the report can say it.

| Case | Answer | Recorded as |
|---|---|---|
| The body is larger than `--max-body-bytes` (2 MiB by default) | `413` | `WebhookBatches.Rejected` |
| The body is not an `EventList` of `audit.k8s.io/v1` (`checkEventList`) | `400` | `WebhookBatches.Rejected` |
| More than `--max-concurrent-batches` batches are in progress for 5 seconds | `429` with `Retry-After: 1` | `WebhookBatches.Throttled` |

The API server tries a batch five times over about 90 seconds and then drops it. The `Retry-After` of a `429` has it repeat each attempt, for about 4 minutes in all. A rejected body is counted once, however many times it is retried, by its status code and SHA-256 (`reject`). The limits on body size and concurrency bound the memory the collector can be made to hold.

One item of a batch that does not decode is emitted as a malformed event. The rest of the batch is still counted.

### Downtime

While the collector is down, the API server retries and then drops batches. The collector cannot see what was dropped. So at start, `Collector.Run` compares the current time with the end of the stored window. If more than one minute passed (`webhookIdleGap` in [`cmd/kuberbacguard/collect.go`](../../cmd/kuberbacguard/collect.go)), it records a gap for that stretch with the message "no events were received for ... before this start; deliveries the sender gave up on in that time are missing".

The API server gives up on a batch about 90 seconds after it first sent it. One minute is shorter than that on purpose. The threshold errs toward recording a gap that was not needed, because a missing gap is the more harmful mistake.

### TLS

The server requires TLS 1.2 or later. It serves plain HTTP only when `--insecure-http` is given. `keyPair.get` checks the certificate and key files on each handshake and loads them again when either changed, so a renewed certificate needs no restart. If a reload fails, for example because the two files were caught halfway through a renewal, the last good pair stays in use.

With `--tls-client-ca-file` a caller must present a certificate that one of the CAs in that file signed (`tls.RequireAndVerifyClientCert`). `clientCAs.get` reads the file again when it changed, in the same way. Each new CA gets a new TLS configuration, so a session a caller resumes cannot outlive the CA that let it in.

## EKS source

EKS does not give you the API server's log file. It ships audit records to a CloudWatch Logs group. [`internal/source/eks.go`](../../internal/source/eks.go) searches that group with `FilterLogEvents`, and [`internal/source/cloud.go`](../../internal/source/cloud.go) holds the reading logic, which does not depend on AWS. The source ID is `eks:` plus the region and the log group.

### Records arrive late

The hard part is order. CloudWatch Logs sorts and filters by each record's own timestamp, but a record can reach the log minutes after records with later timestamps. A reader that moves forward by timestamp skips every record that arrives behind it. A skipped record is a request that looks unused.

`Cloud` solves this with two passes over the same time order.

| Pass | Reads up to | Emits |
|---|---|---|
| Head | The provider's clock minus `--settle` (5 minutes by default) | Records that arrived within `--settle` minus `--margin` of their own timestamp |
| Late | The provider's clock minus `--late` (1 hour by default) | Every other record |

`cloudCursor.owner` decides which pass owns a record. The decision depends only on the record's timestamp and arrival time, so exactly one pass emits each record, whenever it is read. The head pass gives you recent data within minutes. The late pass comes back an hour later and picks up what arrived behind the head pass.

A record that reaches the log more than `--late` minus `--margin` after its timestamp is not read. The source cannot wait forever. It logs a warning when a record arrives later than half that bound, so you can raise `--late` before records are lost.

### Cursor

The cursor payload is `cloudCursor`. It holds a version, the three lateness values, the position of each pass, and the state of the silence detector. A position is a timestamp plus the IDs of the records already read at that exact timestamp, because many records can share one millisecond.

The lateness values are saved at the first start and compared at every later one (`resume`). Which pass owns a record depends on them, so changing them between runs could skip records or read them twice. A run with different values is refused. `--reset-cursor` accepts new values and restarts both passes at the older of the two saved positions. That can count up to `--late` of records twice and skips none.

The window's `Settled` time is the earlier of the two pass positions. Every record dated before it was read. The report says when the window's end is later than `Settled`, because requests in late records may still be missing.

### Silences

A log that stops arriving looks the same as a cluster where nothing happens. `quiet.scan` looks for silences minute by minute, once both passes have read past them.

- A silence of the whole log for at least `--quiet-gap` (10 minutes by default) is recorded as a gap. Logging was off, delivery stalled, or the records are past the log group's retention.
- A silence of one class of request (`get`, `list`, or `watch`) for at least `--class-quiet-gap` (6 hours by default), counted only over minutes in which other records arrived, is recorded as a class gap. An EKS audit policy or setting can drop one kind of request while the rest still arrives.

The source also saves a position when it read a stretch with no records in it (`Collector.Advance`). Otherwise a quiet log would be searched from the same place after every restart.

### Truncated lines

CloudWatch Logs cuts a record that is too long. A cut line is not valid JSON. Dropping it would lose a real request. `audit.Decode` in [`internal/audit/decode.go`](../../internal/audit/decode.go) salvages a cut line when the user, the verb, and the resource are still readable, and counts it as an allowed request.

The authorizer's decision is near the end of the line and was lost. The tool assumes `allow` for two reasons. A line long enough to be cut carries a request body, and the API server decodes a body only after it authorized the request. And if the assumption is ever wrong, it errs toward `Used`. The window counts these lines in `EventsTruncated`, and the report says how many there were.

`Decode` also skips the request and response bodies without holding them in memory, because a managed provider logs bodies for many requests and the tool needs none of them.

### Errors

`classify` in `eks.go` sorts AWS errors. Throttling, server errors, and dropped connections are retried with a backoff that doubles from 1 second to 1 minute, and they move no position. A denied call or a missing log group stops the collector with the error. The AWS SDK's own retries are turned off, so that every request counts against one visible budget of at most two requests per second (`eksMinInterval`).

The source reads the provider's clock from each answer and refuses to run when the local clock is more than 30 seconds off (`Cloud.search`). The two passes are defined relative to that clock, so a wrong local clock would move the line between "settled" and "still arriving".

## What each source can lose, and what it records

| Source | Can lose | How the loss is recorded |
|---|---|---|
| File | Lines in a rotated file that was deleted while the collector was down | A gap from the last event read to the restart |
| File | Lines written before a rewrite in place | A gap from the last event read to the detection |
| Webhook | Batches the API server dropped while the collector was down | A gap from the stored window's end to the start, when longer than 1 minute |
| Webhook | Batches rejected or throttled on every attempt | Counters in the window, and a line in the report. No gap |
| EKS | Records later than `--late` minus `--margin` | A log warning when records approach the bound. No gap |
| EKS | A log that stopped arriving | A gap, or a class gap |
| Any | A line that is not an audit event | `EventsMalformed`, and a line in the report |

The rows that say "no gap" are the known limits. The report states them in its confidence lines, but they do not change a verdict by themselves. [Verdicts](verdicts.md#what-the-rules-do-not-cover) lists them again from the reader's side.
