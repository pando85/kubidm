# SCIM Target Failing: Outbound Provisioning Stuck

An outbound SCIM provisioning target stopped receiving changes: new people are not created on the target system, and
people who left are not deactivated there.

## Symptoms

- `KubidmScimTargetDown` (`kubidm_scim_target_up == 0`) or `KubidmScimTargetStale` (`kubidm_scim_target_pending > 0`
  with an old `kubidm_scim_target_last_success_timestamp_seconds`) fires.
- `kubidm system scim-target status <name>`, or the target in **Admin > SCIM targets** of the web interface, shows a
  last error, or pending changes that do not go down.
- The application behind the target reports missing or outdated accounts.

## Check

Only the server with `scim_provisioning_node = true` (or `KUBIDM_SCIM_PROVISIONING_NODE=true`) pushes, and only it
serves the `kubidm_scim_target_*` metrics. Run the checks against it. Managing targets needs a member of
`idm_scim_provisioning_admins` (such as `admin`).

```bash
kubidm system scim-target list --name admin
kubidm system scim-target status my_app --name admin   # enabled, dry run, last success, last error, pending
curl -sk -H "Authorization: Bearer $(cat /etc/kubidmd/metrics-token)" https://idm.example.com:8443/metrics \
    | grep '^kubidm_scim_target_'
journalctl -u kubidmd | grep 'Outbound SCIM provisioning'
```

Each failed run logs `Outbound SCIM provisioning failed` with `target`, `error` and `pending`. The `error` starts with
`HTTP <status>:` when the target answered:

| Error                                        | Cause                                                               |
| -------------------------------------------- | ------------------------------------------------------------------- |
| `HTTP 401` / `HTTP 403`                      | Bearer token missing, wrong or expired on the target side           |
| `no bearer token is set`                     | No token was ever set, or it was removed                            |
| `HTTP 404` on every request                  | Wrong base URL (it must end at the SCIM root, eg `/scim/v2`)        |
| `HTTP 429` / `HTTP 5xx`, `unable to connect` | Target overloaded or down; retried on its own                       |
| `the target is too slow`                     | The operations of a run stop after 10 minutes; the next run goes on |
| `the response is larger than`                | The target answered with more than 64 MiB                           |
| `HTTP 400` / `HTTP 409` for one resource     | The target rejects an attribute or holds a conflicting user         |

No log line and no metric at all means the engine is not running on this server, or the target is disabled. A log line
`Outbound SCIM provisioning dry run: would apply` means the target is in dry run and sends nothing.

## Fix

1. **Target down or throttling**: nothing to do in Kubidm. Failed runs are retried with a doubling delay from 1 second
   up to 5 minutes, plus jitter, and a `Retry-After` of the target is honoured up to one hour. Once the target is back,
   force an immediate run:

   ```bash
   kubidm system scim-target reconcile my_app --name admin
   ```

2. **Credential**: set a new token (it is prompted for, or read from stdin, never from the command line), then
   reconcile:

   ```bash
   printf '%s' "$TOKEN" | kubidm system scim-target set-bearer-token my_app --from-stdin --name admin
   ```

3. **URL**: `kubidm system scim-target set-url my_app https://app.example.com/scim/v2 --name admin`. The URL must be
   `https` unless it is a loopback address; redirects are not followed.
4. **Unsure what a fix will send**: switch the target to dry run, reconcile, and read the
   `Outbound SCIM provisioning dry run: would apply` log lines (operation and UUID of each change). Switch it back with
   `false` to send them:

   ```bash
   kubidm system scim-target dry-run my_app true --name admin
   kubidm system scim-target reconcile my_app --name admin
   kubidm system scim-target dry-run my_app false --name admin
   ```

5. **Engine not running**: set `scim_provisioning_node = true` on exactly one writable server and restart it. To move
   it, unset it on the old server first. The SCIM ids assigned by the target are kept in
   `<db_path>.scim-provisioning.json` on that server; on a new server they are rebuilt by the first full reconcile.
6. **Stop the damage** while the target is investigated: `kubidm system scim-target disable my_app --name admin`.
   Nothing is removed from the target system; `enable` resumes from the current content.

## A token in an old error

Kubidm 1.13.0-rc.1 to rc.3 kept the error `detail` of a target as it was. A target that repeats the `Authorization`
header there put its bearer token into the last error of the target entry, the server log and the audit sinks. Later
releases drop the `detail` of a `401`, and withhold any other that repeats the token, showing
`[detail withheld: it repeats the bearer token]`. A token made of ordinary words can have a harmless detail withheld.

The last error of an enabled target is replaced or cleared by the next run that differs. A disabled target keeps it.
Server logs, audit logs and backups are not rewritten. If the token may be in any of them, issue a new one on the
target, revoke the old one, and set it with `kubidm system scim-target set-bearer-token my_app --name admin`.

## Verify recovery

- `kubidm system scim-target status my_app --name admin` shows a recent last success, no last error and no pending
  changes.
- `kubidm_scim_target_up{target="my_app"}` is 1, `kubidm_scim_target_pending{target="my_app"}` is 0, and
  `kubidm_scim_target_operations_total{result="failure"}` stops growing.
- A `scim.provisioning_completed` audit event reports the operations applied.

## See also

- [Outbound SCIM provisioning](../integrations/scim_provisioning.md)
- [Health endpoints and metrics](health_and_metrics.md)
- [Audit events](../audit_events.md)
