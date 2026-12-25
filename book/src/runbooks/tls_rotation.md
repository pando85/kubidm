# TLS Rotation: Server Certificate, Client CA and Replication Certificates

How to replace the HTTPS and LDAPS certificate without a restart, and how to renew a replication certificate before it
expires.

## Symptoms

- Clients report an expired or soon to expire certificate on the HTTPS (`bindaddress`) or LDAPS (`ldapbindaddress`)
  listener.
- Certificate based client authentication fails after the client CA changed.
- Replication peers stop syncing with `Replication TLS setup error, disconnecting client` in their logs, and `/readyz`
  turns `degraded` (see [Replication](replication.md)).

## Check

```bash
# Server certificate as served: HTTPS (bindaddress), then LDAPS (ldapbindaddress).
openssl s_client -connect idm.example.com:8443 -servername idm.example.com </dev/null 2>/dev/null \
    | openssl x509 -noout -subject -enddate
openssl s_client -connect idm.example.com:636 </dev/null 2>/dev/null | openssl x509 -noout -enddate

# Replication certificate of this node: look at not_after and expired.
kubidmd show-replication-certificate-metadata -c /etc/kubidmd/server.toml
```

## Fix

### Server certificate and client CA

The server reads `tls_chain`, `tls_key` and `tls_client_ca` again on reload. The paths themselves are fixed at startup:
changing them in `server.toml` needs a restart.

1. Replace the files in place, keeping the paths of `server.toml`. The key must be readable by the server user.
   `tls_client_ca` is a directory of PEM certificates named by their OpenSSL hash (`<hash>.0`, as made by
   `openssl rehash <dir>`).
2. Reload, either with the signal or through the admin socket:

   ```bash
   systemctl reload kubidmd          # the unit's ExecReload runs "kubidmd scripting reload"
   kill -HUP "$(pidof kubidmd)"      # equivalent
   kubidmd scripting reload -c /etc/kubidmd/server.toml
   ```

3. Check the log of the reload (`journalctl -u kubidmd`). Success logs `TLS acceptor reload notification sent`, then
   `Reloaded http tls acceptor` and, with LDAP configured, `Reloaded ldap tls acceptor`. On
   `Failed to configure and reload TLS acceptor` the server keeps serving the previous certificate: fix the files (chain
   order, key type and size, permissions, client CA file names) and reload again.

New connections get the new certificate; established connections keep the old one until they close. A reload also
reloads the migrations and restarts the replication tasks, which is harmless.

### Replication certificates

Each node has its own self-signed replication certificate (4 years by default), stored in its database. Its peers trust
it by the copy in their `[replication."repl://..."]` section (`partner_cert`, `supplier_cert` or `consumer_cert`).

1. On the node whose certificate expires, renew it. The command prints the new certificate and restarts the replication
   listener:

   ```bash
   kubidmd renew-replication-certificate -c /etc/kubidmd/server.toml
   ```

2. On every peer that lists this node, replace the old certificate in `server.toml` with the printed value, then
   **restart** the peer: replication peer certificates are read at startup only, a reload does not pick them up.
3. Renew the nodes one at a time. Until step 2 is done on a peer, replication between the two is down, which makes them
   `degraded` but keeps them ready.

## Verify recovery

- `openssl s_client` above prints the new `notAfter`.
- `kubidmd show-replication-certificate-metadata` prints the new `not_after` and `expired : false`.
- `/readyz` on every node shows `"replication_state":"healthy"` and `peers.healthy` equal to `peers.total` within a few
  `task_poll_interval`s.

## See also

- [Server configuration](../server_configuration.md)
- [Replication administration](../repl/administration.md)
- [Replication](replication.md)
