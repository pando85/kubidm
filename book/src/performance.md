# Performance

These numbers come from a load test of one Kubidm server, run before the first release, next to Kanidm 1.12.4 on the
same machine and data. They are a baseline to size a deployment and to spot regressions, not a guarantee: measure your
own workload on your own hardware.

## Test setup

| Item     | Value                                                                                                     |
| -------- | --------------------------------------------------------------------------------------------------------- |
| CPU      | AMD Ryzen 9 5950X, 16 cores / 32 threads                                                                  |
| Memory   | 62 GiB                                                                                                    |
| Storage  | NVMe under ZFS; one `fdatasync` takes about 4.2 ms                                                        |
| OS       | Linux 6.18                                                                                                |
| Build    | `kubidmd` release build, run as a local binary (no container), default configuration                      |
| Database | 10 000 persons (password), 500 groups nested 4-ary, 3 direct groups per person, one dynamic group         |
| Fork use | 34 time-bounded grants on 10 groups, an OAuth2 client with a sign-in policy, the default audit log sink   |
| Client   | `orca` on the same host for HTTPS logins, reads and writes; Python clients for LDAP and OAuth2 authorise  |
| Upstream | Kanidm 1.12.4 built from source, same persons, groups, memberships and OAuth2 client, on the same machine |
| Runs     | `orca` runs: 60 s after a 30 s warm-up; LDAP and OAuth2 runs: 30 s. Shared machine with other jobs        |

Each `orca` actor is one person. `auth` actors log in with a password and log out; `reader` actors log in once and then
read their own group memberships once a second; `writer` actors log in, reauthenticate and then change their own email
address once a second. Latencies are measured by the client, end to end, over TLS on the loopback interface.

## Results

| Scenario                                    | Server        | Throughput | p50    | p95    | p99     | Errors | CPU (cores) |
| ------------------------------------------- | ------------- | ---------- | ------ | ------ | ------- | ------ | ----------- |
| Password login, 50 actors (saturated)       | Kubidm        | 55 /s      | 741 ms | 821 ms | 943 ms  | 0 %    | 1.5         |
|                                             | Kanidm 1.12.4 | 59 /s      | 691 ms | 733 ms | 746 ms  | 0 %    | 1.4         |
| Read own memberships, 1000 actors           | Kubidm        | 909 /s     | 1.1 ms | 2.5 ms | 83 ms   | 0 %    | 0.8         |
|                                             | Kanidm 1.12.4 | 848 /s     | 1.2 ms | 3.9 ms | 1420 ms | 0 %    | 0.7         |
| Self-service write, 200 actors (saturated)  | Kubidm        | 154 /s     | 232 ms | 681 ms | 996 ms  | 0 %    | 0.6         |
|                                             | Kanidm 1.12.4 | 146 /s     | 341 ms | 484 ms | 555 ms  | 0 %    | 0.6         |
| Self-service write, 1000 actors (overload)  | Kubidm        | 121 /s     | 3.2 s  | 5.0 s  | 5.3 s   | 11 %   | 1.1         |
|                                             | Kanidm 1.12.4 | 119 /s     | 3.9 s  | 6.8 s  | 7.1 s   | 6 %    | 1.0         |
| LDAPS search of a person, 16 connections    | Kubidm        | 357 /s     | 43 ms  | 50 ms  | 54 ms   | 0 %    | 0.2         |
|                                             | Kanidm 1.12.4 | 337 /s     | 47 ms  | 56 ms  | 65 ms   | 0 %    | 0.2         |
| OAuth2 authorise, 8 clients, sign-in policy | Kubidm        | 1674 /s    | 4.2 ms | 9.2 ms | 13.8 ms | 0 %    | 0.9         |
| OAuth2 authorise, 8 clients, no policy      | Kubidm        | 1895 /s    | 3.9 ms | 7.5 ms | 10.0 ms | 0 %    | 1.0         |
|                                             | Kanidm 1.12.4 | 1938 /s    | 3.8 ms | 7.4 ms | 9.7 ms  | 0 %    | 0.9         |

The LDAP clients bind with a service account API token; the OAuth2 clients are logged in persons asking a public client
for an authorisation code, up to the consent screen.

Memory: after loading the data set, an idle Kubidm server used about 2.2 GiB resident and Kanidm 1.12.4 about 1.7 GiB.
Under overload both grew to about 3.8 GiB, Kubidm to 4.3 GiB in a login storm. A freshly started Kubidm server with the
same database uses about 1.3 GiB until its caches fill. Idle, both use less than 0.1 % of a core.

What the numbers say:

- **Logins are bound by password hashing and the serialised write of the session.** Both servers peak at 55-60 password
  logins per second on this machine, using about 1.5 cores. Plan for the login rate of a burst (the start of a working
  day, clients reconnecting after an outage). Beyond it, requests queue and then fail with
  `Failed to acquire read ticket, server is overloaded.` When 10 000 actors logged in at once, both servers completed
  about 30 logins per second and failed 25-57 % of all requests during the minute measured.
- **Writes are serialised and wait for the disk.** One write transaction runs at a time and each syncs the database to
  disk, so the write rate follows the sync latency of the volume, not the number of cores. Over the session the same
  write run gave 105-171 writes per second as other jobs loaded the shared disk pool.
- **Reads scale.** Reads of a logged in user stay at about 1 ms until the server runs out of read tickets.
- **LDAP** latency here is the round trip of the client used; the server stays below a quarter of a core.

## Cost of Kubidm features

Each feature was measured against a run of the default configuration made just before or after it, restarting the server
in between, because the write rate drifted with the load of the shared disk:

| Change from the default configuration                     | With the change             | Default next to it | Effect           |
| --------------------------------------------------------- | --------------------------- | ------------------ | ---------------- |
| `[audit] log = false` (no audit events in the server log) | 171 writes/s, 58 logins/s   | 154-158, 53        | Within the noise |
| Audit events also to a JSON file (`[audit.json]`)         | 166 writes/s, 58 logins/s   | 154-158, 53        | Within the noise |
| WAL archive, `open_segment_journal = "Commit"` (default)  | 92-96 writes/s, 61 logins/s | 141-158, 53        | About 37 % fewer |
| WAL archive, `open_segment_journal = "Interval"`          | 128-130 writes/s            | 141-149            | About 10 % fewer |
| 1000 active time-bounded grants (instead of none)         | 114-115 writes/s            | 105-115            | None measured    |
| A dynamic group whose rule matches every person           | 123 writes/s                | 125                | None measured    |
| Sign-in policy on the OAuth2 client                       | 1674 and 1939 authorise/s   | 1895 and 1984      | 2-12 % fewer     |

- **WAL archiving** with the default `Commit` journal adds one disk sync to every write transaction. On this storage
  (4.2 ms per sync) that cut the write rate by about 37 %; logins, bound by the CPU, did not slow down. With `Interval`
  the cost is about 10 %, and a crash of the server still loses nothing; only a power loss or an operating system crash
  can lose up to one interval of the archive. See [What Can Be Lost](backup_and_restore.md#what-can-be-lost). Measure
  the sync latency of your volume before choosing: network volumes take 5-20 ms per sync.
- **Time-bounded memberships** are checked every second in a read transaction. With 1000 active grants an idle server
  used 0.33 % of a core for it (0.07 % with 34 grants); the cost grows with the number of grants.
- **Sign-in policies** are evaluated in every OAuth2 authorise request.

Administrative writes, run one after the other by one client (200 of each, two rounds, on otherwise idle servers):

| Operation                      | Kubidm p50 | Kanidm 1.12.4 p50 |
| ------------------------------ | ---------- | ----------------- |
| Create a group                 | 15-18 ms   | 10-14 ms          |
| Add 20 persons to a group      | 32 ms      | 21-28 ms          |
| Delete a group with 20 members | 167-174 ms | 224-244 ms        |

## Reproducing

The load generator is `tools/orca` (see its README): `orca setup-wizard` writes a profile, then `orca generate`,
`orca populate` and `orca run` drive a server started with `kubidmd server`. Build both with the release profile, and
run the client on another host, or pin it to other cores, so that it does not compete with the server.
