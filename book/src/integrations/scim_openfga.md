# SCIM to OpenFGA

Kubidm manages identities and groups. It does not decide what a user may do inside an application. That belongs to an
authorisation engine such as [OpenFGA](https://openfga.dev). The `kubidm-scim-openfga` adapter connects the two. It is a
small SCIM 2.0 service that receives Kubidm's [outbound SCIM pushes](scim_provisioning.md) and writes them to an OpenFGA
store as relationship tuples. Your application then asks OpenFGA whether the user in a Kubidm token may do something.

```text
Kubidm ──SCIM──▶ kubidm-scim-openfga ──tuples──▶ OpenFGA ◀──check── your application
```

## What the adapter writes

The adapter owns the `member` relation on `group:` objects, held by a `user:` or a `group:<id>#member`. These are its
managed tuples, and the only ones it writes or deletes. The ids are Kubidm entry UUIDs:

| Kubidm                                  | OpenFGA tuples                                                          |
| --------------------------------------- | ----------------------------------------------------------------------- |
| person `<u>` is a member of group `<g>` | `user:<u>` `member` `group:<g>`, written                                |
| group `<c>` is nested in group `<p>`    | `group:<c>#member` `member` `group:<p>`, written                        |
| person deactivated or deleted           | `user:<u>` `member` `group:*`, deleted                                  |
| group deleted                           | `* member group:<g>` and `group:<g>#member` `member` `group:*`, deleted |

Only active users appear as members. Nested groups are not flattened, so OpenFGA resolves membership through them.

Kubidm puts the entry UUID in the SCIM `externalId`. The adapter uses it as the SCIM `id` and in the tuples. It is also
the `sub` claim of Kubidm OAuth2 and OpenID Connect tokens, so an application checks `user:<sub>` without any lookup.

Deactivation removes the user from every group. When Kubidm sends `active: false`, which it does when an account
expires, is disabled or leaves the target's scope, the adapter deletes the user's managed tuples, so every permission
granted through a group goes at once. Tuples your application wrote are not touched: a direct grant such as
`user:<u> viewer document:budget` stays, and still allows that user until your application deletes it. Reactivation
restores the group memberships. Grant permissions to groups where you can, so that deactivation revokes them; if you
grant to users directly, clean those tuples up yourself when a user leaves.

Do not write managed tuples from your application. The adapter treats every `member` tuple on a `group:` object as its
own, and the next change or full sync deletes the ones Kubidm did not send.

## Authorisation model

The adapter needs a model with a `user` type and a `group` type whose `member` relation accepts `user` and
`group#member`. `tools/scim_openfga/model.fga` is a starting point, with a `document` type to show how applications use
groups:

```text
model
  schema 1.1

type user

type group
  relations
    define member: [user, group#member]

type document
  relations
    define owner: [user]
    define editor: [user, group#member] or owner
    define viewer: [user, group#member] or editor
```

`tools/scim_openfga/model.json` is the same model in the JSON form of the OpenFGA API.

## Running the adapter

Create a store and write the model, for example with the OpenFGA CLI:

```bash
fga store create --name kubidm --model tools/scim_openfga/model.fga
```

Note the store id and the authorisation model id. Then run the adapter next to the Kubidm provisioning node. Kubidm only
sends SCIM over plain `http` to a loopback address, so run the adapter as a sidecar in the same pod or host, or put TLS
in front of it.

The adapter itself only speaks plain HTTP, and the bearer token is sent with every request. Never expose its port to a
network without TLS: whoever reads the token can change every membership that the adapter manages.

| Environment variable             | Meaning                                                                           |
| -------------------------------- | --------------------------------------------------------------------------------- |
| `SCIM_OPENFGA_LISTEN`            | Listen address. Default `127.0.0.1:8080`                                          |
| `SCIM_BEARER_TOKEN`              | The bearer token Kubidm must send. At least 16 characters                         |
| `SCIM_BEARER_TOKEN_FILE`         | A file with that token, instead of `SCIM_BEARER_TOKEN`                            |
| `OPENFGA_API_URL`                | OpenFGA HTTP API, for example `http://openfga:8080`                               |
| `OPENFGA_STORE_ID`               | Store id                                                                          |
| `OPENFGA_AUTHORIZATION_MODEL_ID` | Model id used for writes. Default: the latest model of the store                  |
| `OPENFGA_API_TOKEN`              | Pre-shared key for OpenFGA, if it requires one                                    |
| `SCIM_OPENFGA_STATE_FILE`        | Keeps the users and groups across restarts. Without it, the state is only in RAM. |
| `RUST_LOG`                       | Log filter. Default `info`                                                        |

```bash
export SCIM_BEARER_TOKEN="$(openssl rand -hex 32)"
export OPENFGA_API_URL=http://openfga:8080
export OPENFGA_STORE_ID=01J...
export OPENFGA_AUTHORIZATION_MODEL_ID=01J...
export SCIM_OPENFGA_STATE_FILE=/var/lib/kubidm-scim-openfga/state.json
kubidm-scim-openfga
```

To build a container image from the repository root:

```bash
docker build -f tools/scim_openfga/Dockerfile -t kubidm-scim-openfga .
```

The image listens on `0.0.0.0:8080`, over plain HTTP on every interface, so that a TLS proxy in another container can
reach it. As a sidecar of Kubidm, set `SCIM_OPENFGA_LISTEN=127.0.0.1:8080`, so that nothing outside the pod can connect.
The kubelet can't reach `/healthz` then either. Otherwise restrict the port with a network policy. `GET /healthz`
answers without authentication and can be used as a probe.

## Pointing Kubidm at the adapter

Create a target for the adapter, give it the same bearer token, choose who is sent and which groups, and enable it. See
[Outbound SCIM Provisioning](scim_provisioning.md) for each option.

```bash
kubidm system scim-target create openfga http://127.0.0.1:8080/scim/v2 --name admin
kubidm system scim-target set-bearer-token openfga --name admin
kubidm system scim-target add-scope-group openfga app_users --name admin
kubidm system scim-target add-group openfga app_editors app_viewers --name admin
kubidm system scim-target enable openfga --name admin
kubidm system scim-target status openfga --name admin
```

Keep the target's deprovision mode at `deactivate` (the default) or set it to `delete`. Both remove the user's group
memberships and keep your application's tuples.

## Checking a permission in your application

Your application grants permissions to Kubidm groups:

```bash
curl -s -X POST "$OPENFGA_API_URL/stores/$OPENFGA_STORE_ID/write" \
  -H 'content-type: application/json' \
  -d '{"writes": {"tuple_keys": [
        {"user": "group:<app_editors uuid>#member", "relation": "editor", "object": "document:roadmap"}
      ]}}'
```

Then, for each request, it takes `sub` from the validated Kubidm access or ID token and asks OpenFGA:

```bash
curl -s -X POST "$OPENFGA_API_URL/stores/$OPENFGA_STORE_ID/check" \
  -H 'content-type: application/json' \
  -d '{"tuple_key": {"user": "user:<sub>", "relation": "viewer", "object": "document:roadmap"}}'
# {"allowed": true, ...}
```

A group's UUID is shown by `kubidm group get <name>`. Group names can change and UUIDs cannot, so store UUIDs in tuples.

## Full sync

`POST /full-sync`, with the bearer token, brings the managed tuples in OpenFGA in line with the adapter. It adds the
ones that are missing and deletes the `member` tuples on `group:` objects that the adapter did not write, which include
those of users and groups that are gone or inactive. It never deletes any other tuple. It reads the whole store, since
OpenFGA can not list a relation across all objects of a type otherwise. Running it twice changes nothing the second
time.

- With an empty body, it syncs from the adapter's current state.
- With a body `{"Users": [...], "Groups": [...]}` of SCIM resources, it first replaces the state with that list.

The adapter runs a full sync on start when it loaded a state file. Kubidm's periodic reconcile repairs the adapter's own
state, so drift in either place goes away.

Without a state file, a restarted adapter is empty until Kubidm's next reconcile. Calling `/full-sync` with an empty
body in that window deletes the managed tuples. Use a state file, or trigger a reconcile from Kubidm first.

## Errors

When OpenFGA rejects a write or can not be reached, the adapter answers `503` and keeps its previous state. Kubidm
retries with backoff, and the next reconcile repairs anything left over.
