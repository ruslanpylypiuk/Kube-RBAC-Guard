---
name: No false Unused
description: Reviews a pull request for changes that could report a permission in use as Unused, and for other correctness bugs.
scopeMode: task
labels:
  - value: approve
    score: 1.0
    description: No path to a false Unused and no correctness bug found in the changed code.
  - value: needs_evidence
    score: 0.5
    description: A risky behaviour changed and no test in the pull request covers it.
  - value: block
    score: 0.0
    description: A concrete input makes the changed code report a used permission as Unused, lose usage, or fail.
passingScore: 0.8
---
# Rubric

KubeRBACGuard reads Kubernetes API server audit logs, records which RBAC permissions each subject uses, and reports the unused ones. People delete permissions based on that report. The worst failure is a false `Unused`: a permission that is in use, reported as safe to remove. When the log cannot prove that a permission was not used, the verdict must be `Unobservable`.

Check the changed code against these rules, in this order.

1. **No lost usage.** Every audit event that shows an allowed request is counted or explicitly accounted for. Look for events dropped by a filter, a parse error, a page or file boundary, log rotation, a truncated line, late delivery, a retry or a shutdown.
2. **Counts and cursor move together.** Usage, the observed window and the resume cursor are saved in one transaction. A cursor that moves past events not yet saved loses them. Counting an event twice is far less harmful than losing it.
3. **Matching follows the Kubernetes authorizer.** Wildcards, subresources, `resourceNames`, non-resource URLs, API groups, namespaces, groups and impersonation match as they do in Kubernetes. Checks that a request implies but the log omits are credited too.
4. **Doubt reads Unobservable.** A verb, resource or time range that the source does not deliver, or may not have delivered, never reads `Unused`.
5. **The tool changes nothing.** It only reads from the cluster and the cloud account. Its chart grants no more than the code calls. The UI writes only its own exceptions.
6. **Secrets stay private.** Tokens, request bodies and credentials are never stored, logged or returned by the API.
7. **General correctness.** Concurrency, error handling, resource leaks, time and timezone handling, and SQL.
8. **Tests.** A change to rules 1 to 4 has a test that fails without it.

Report a finding only when you can name the input or state that triggers it and the wrong result that follows. Leave out style, naming, formatting and praise. Linters already cover those. Do not report a concern that the code you were given already handles. No findings is a good answer.

Return `block` only when at least one finding has high severity. Return `needs_evidence` when a change to rules 1 to 4 has no test. Otherwise return `approve`.
