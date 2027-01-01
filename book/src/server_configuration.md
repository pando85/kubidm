# Server Configuration

In this section we will configure your server and create its container instance.

## Where the files are

The server's files are in other places in a container than on a host:

| What                 | Container image           | Debian package                       | Release archive and `platform/linux` unit   |
| -------------------- | ------------------------- | ------------------------------------ | ------------------------------------------- |
| Configuration file   | `/data/server.toml`       | `/etc/kubidmd/server.toml`           | `/etc/kubidm/server.toml`                   |
| Database (`db_path`) | usually `/data/kubidm.db` | `/var/lib/private/kubidmd/kubidm.db` | usually `/var/lib/private/kubidm/kubidm.db` |
| TLS chain and key    | usually in `/data/`       | `/etc/kubidmd/chain.pem`, `key.pem`  | as set in `server.toml`                     |
| Local backups        | as set in `server.toml`   | `/var/lib/private/kubidmd/backups/`  | as set in `server.toml`                     |
| Migrations directory | `/data/migrations.d`      | `/etc/kubidm/migrations.d`           | `/etc/kubidm/migrations.d`                  |
| Admin socket         | `/data/kanidmd.sock`      | `/var/run/kubidmd/sock`              | `/var/run/kubidmd/sock`                     |
| Web UI files         | `/hpkg`                   | `/usr/share/kubidmd/static`          | `/usr/share/kubidm/ui/hpkg`                 |
| Server binary        | `/sbin/kubidmd`           | `/usr/bin/kubidmd`                   | `/usr/sbin/kubidmd` (what the unit runs)    |
| systemd unit         | none                      | `kubidmd.service`                    | `kanidmd.service`                           |

A database migrated from Kanidm is usually `kanidm.db`. The release archive holds only the binary and the web UI files
(`hpkg`): copy them to the paths above. `/var/lib/kubidmd` and `/var/lib/kubidm` are symbolic links that systemd makes
to the directories in `/var/lib/private/`.

Commands in this book that use `/data/` are for containers. The runbooks and examples that use `/etc/kubidmd/` and
`/var/lib/private/kubidmd/` use the paths of the Debian package: replace them with yours.

## Configuring server.toml

There are two methods for configuration:

1. Providing a configuration file in the volume named `server.toml`. (Within the container it should be
   `/data/server.toml`)
2. Using environment variables to specify configuration options (uppercased, prefixed with `KUBIDM_`).

You can use one or both methods, but environment variables take precedence over options specified in files.The full
options and explanations are in the
[kubidmd_core::config::ServerConfig](https://pando85.github.io/kubidm/master/rustdoc/kubidmd_core/config/struct.ServerConfig.html)
docs page for your particular build.

> [!WARNING]
>
> You MUST set the `domain`, `origin`, `tls_chain` and `tls_key` options via one method or the other, or the server
> cannot start!

The following is a commented example configuration.

```toml
{{#rustdoc_include ../../examples/server_container.toml}}
```

This example is located in
[examples/server_container.toml](https://github.com/pando85/kubidm/blob/master/examples/server_container.toml).

> [!WARNING]
>
> You MUST set the "domain" name correctly, aligned with your "origin", else the server may refuse to start or some
> features (e.g. WebAuthn, OAuth2) may not work correctly!

### Password strength

New passwords need a strength of 4, which means more than 10^10 guesses. On a home server you can ask for less with
`password_minimum_strength`, or with the environment variable `KUBIDM_PASSWORD_MINIMUM_STRENGTH`:

```toml
password_minimum_strength = 3
```

The value can be 2, 3 or 4. With another one `kubidmd configtest` fails and the server doesn't start. Put the line
before the first `[section]` of the file, or it is not read as this option. If the value is below 4, the server says so
in its log when it starts. If you have several servers, set the same value on all of them, because it is not replicated.

Read [Password Quality](accounts/account_policy.md#password-quality) before you change it: it explains what each value
means, also if a backup is stolen, and has an example.

### Check the configuration is valid

You should test your configuration is valid before you proceed. This defaults to using `-c /data/server.toml`. The
`kubidmd` volume was created in the [evaluation quickstart](evaluation_quickstart.md)

```bash
docker run --rm -i -t -v kubidmd:/data \
    ghcr.io/pando85/kubidmd:latest /sbin/kubidmd configtest
```

## Run the Server

Now we can run the server so that it can accept connections. The container defaults to using a configuration file in
`/data/server.toml`.

```bash
docker run -p 443:8443 -v kubidmd:/data ghcr.io/pando85/kubidmd:latest
```

### Using the `NET_BIND_SERVICE` capability

If you plan to run without using docker port mapping or some other reverse proxy, and your `bindaddress` or
`ldapbindaddress` port is less than `1024` you will need the `NET_BIND_SERVICE` in docker to allow these port binds. You
can add this with `--cap-add` in your docker run command.

```bash
docker run --cap-add NET_BIND_SERVICE \
  --network [host OR macvlan OR ipvlan] \
  -v kubidmd:/data \
  ghcr.io/pando85/kubidmd:latest
```

> [!TIP]
>
> However you choose to run your server, you should document and keep note of the docker run / create command you chose
> to start the instance. This will be used in the upgrade procedure.

### Default Admin Accounts

Now that the server is running, you can initialise the default admin accounts. There are two parallel admin accounts
that have separate functions. `admin` which manages Kubidm's configuration, and `idm_admin` which manages accounts and
groups in Kubidm.

You should consider these as "break-glass" accounts. They exist to allow the server to be bootstrapped and accessed in
emergencies. They are not intended for day-to-day use.

These commands will generate a new random password for the admin accounts. You must run the commands as the same user as
the kubidmd process or as root. This defaults to using `-c /data/server.toml`.

```bash
docker exec -i -t <container name> \
  kubidmd recover-account admin
#  new_password: "xjgG4..."
```

```bash
docker exec -i -t <container name> \
  kubidmd recover-account idm_admin
#  new_password: "9Eux1..."
```
