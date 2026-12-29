# Generate least-privilege roles

A report suggests edits to the roles you have. Those roles are often shared, so an edit changes access for every subject bound to them. `generate` gives one identity roles of its own instead, and leaves the shared ones as they are.

You need recorded usage that covers your slowest cycle, and permission to `list` RBAC objects. To run the steps at the end, you also need permission to create and change roles and bindings.

## Write the plan

```bash
kuberbacguard generate --cluster prod --db rbac.db \
  --subject ServiceAccount:demo/excess --out plan.yaml
```

Name a user as `User:<name>`. A Group has no plan, because only a User or a ServiceAccount makes requests of its own.

To plan for every User and ServiceAccount that would lose a permission, use `--all`. The web UI writes the same plan: select an identity and click **Generate roles**.

To plan by the last days alone, add `--idle`, such as `--idle 168h` for 7 days. The plan then drops what was last used before that, and it can replace a binding that was created inside the window but longer ago than that. The first comment of the file names the threshold. At the same threshold the web UI writes the same plan. [Judge the last days alone](review-a-report.md#judge-the-last-days-alone) says when to use it.

## Read what it drops

The file starts with comments that say what changes for the identity.

```yaml
# == ServiceAccount:demo/excess: kbg-sa-demo.excess
# Creates Role and RoleBinding in demo (2 rules).
# Leaves:
#   RoleBinding demo/excess (Role demo/excess): subjects[0]; deleted at the end, as it binds no one else
# Drops, never used:
#   RoleBinding demo/excess → Role demo/excess rule 0: create,delete pods
#   RoleBinding demo/excess → Role demo/excess rule 1: get secrets
# Steps:
#   1. Create its roles and bindings. They grant nothing it does not hold now.
#        kubectl apply -f plan.yaml -l 'kuberbacguard.io/plan=kbg-sa-demo.excess'
#   ...
```

Check every line under **Drops** with the owner of the workload.

> [!WARNING]
> A dropped permission is one that no request needed during the observation window. If something needs it less often than that, [record an exception](review-a-report.md#keep-a-permission-that-is-rare-but-needed) and generate the plan again.

The new roles hold these permissions and no others:

- What the identity used, as the requests that were seen.
- What it holds that the audit log cannot show, since something may need it.
- What an exception keeps.

They never hold a wildcard the identity did not need in full, and never anything it does not hold now.

A request in a namespace becomes a rule of a Role in that namespace, also when a ClusterRoleBinding allowed it everywhere. An operator that works in every namespace is then refused in the next one you create. The plan says so under **Notes**, with the namespaces it saw. For such an operator, move those rules into the ClusterRole of the plan, or keep its old binding.

## Run the steps

The steps are in the file, with the commands. Run them in order. They create the new access before they take the old away.

1. Create the roles and bindings.
2. Check that the bindings exist and name the identity.
3. Take the identity out of its old bindings. Each patch first tests the entry it removes, so it fails if the binding changed since the plan was written.
4. Check what the identity can do now, and that the workload works.
5. If a request it needs is refused, put it back with the reverse patch in the file.
6. Delete the old bindings that now bind no one.

## What stays as it is

The plan lists some bindings under **Keeps**, each with the reason. It leaves alone the bindings that reach the identity through a group, those that Kubernetes manages, and those the window cannot vouch for, such as one created or changed inside it. For a change that is a while ago, generate again with an `--idle` shorter than the time since. Without `--idle` the window is all that was recorded, and the change stays inside it.

If there is no plan at all, the command says why. One reason is a log that covers less than `--idle`. [When there is no plan](../internals/report-generate-ui.md#when-there-is-no-plan) lists the reasons.
