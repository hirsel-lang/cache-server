# Hirsel cache server

An HTTPS depot for signed Hirsel compiler artifacts and test verdicts. The server verifies each
upload independently: the `.hpack` FORMAT 2 layout, section and row bounds,
stored payload hashes, and its `AUTH` section. `AUTH` must hold exactly one
Ed25519 signature by the uploader's key over `hirsel.pack.v2\0` and the pack
root. The server refuses ML-DSA-87 and unknown algorithms, alone or beside
the Ed25519 entry, and FORMAT 1 packs. A catalog can reference only admitted
packs of its own namespace and signing key, with the size and index offset
recorded during admission.

| Resource | Read | Write |
| --- | --- | --- |
| `/m/p/<sha256>`, `/e/<ns>/p/<sha256>`, `/t/<tenant>/p/<sha256>` | GET, byte Range, HEAD | PUT with `If-None-Match: *` |
| `/m/c/<keyid>/<scope>`, `/e/<ns>/c/<keyid>/<scope>`, `/t/<tenant>/c/<keyid>/<scope>` | GET, byte Range, HEAD | PUT with `If-None-Match: *` to create or `If-Match: <etag>` to replace |

`<ns>` is one or more `/`-separated segments. A tenant ID is exactly one segment. Every segment matches
`[A-Za-z0-9._-]+` and is neither `.` nor `..`. A path with a bad segment,
an empty segment, a percent-escape or a query returns 400. A well-formed path
that names no resource returns 404. Both resources return a strong ETag and
honor `If-None-Match` on reads. The server returns 412 for a failed write
precondition. A signing key proves the pack's origin separately from the
request's bearer credential.

## Trust tiers

Every depot operation needs a bearer credential. Without one the server
returns 401. The server maps the credential to a namespace and never trusts a
namespace the client claims. Any other access returns 403.

| Credential | Reads | Writes |
| --- | --- | --- |
| T2: `write_token`, or OIDC push on `write_ref` | `m/` | `m/` |
| `read_token` | `m/` | nothing |
| T1: OIDC `pull_request` on `refs/pull/<n>/merge` | `m/` and `e/<repository_id>/<n>/` | `e/<repository_id>/<n>/` |
| Tenant credential | its `t/<tenant>/` namespace | its `t/<tenant>/` namespace |

A T1 client sets its cache namespace to `<repository_id>/<n>`. Test verdicts
carry the tier of the namespace they are written to: `Sentinel` in `m/` and
`Ephemeral` in `e/`. Any other verdict tier returns 403. Objects in `e/`
expire `ephemeral_ttl_ms` after a catalog was saved or a pack was last uploaded or listed.
Choose a positive interval of at most seven days (604800000 ms). Reads and write
preconditions treat expired objects as absent even before collection. An expired pack must
be uploaded again before another catalog can list it. Within a running server, retention
continues to advance on the monotonic clock if the wall clock moves back.

## Run natively

Use Hirsel 0.6.0 and an existing S3-compatible bucket with path-style HTTPS
access. The executable serves TLS itself. Docker, Compose and a separate database
are unnecessary. To exercise the server without a bucket, see [Verification](#verification).

1. Create private `config/` and `secrets/` directories beside this README.
   Copy [settings.json](examples/settings.json) to `config/settings.json`.
   Set the public hostname, endpoint, region, bucket, unique prefix, access key ID
   and builder public key. The placeholder key deliberately fails validation.
2. Install the PEM chain in `config/chain.pem` and the matching unencrypted PKCS#8
   DER key in `secrets/tls.key`. Put the S3 secret access key in `secrets/object.key`.
   Supply independent random bearer token strings in `secrets/read.token` and
   `secrets/write.token`, without trailing newlines. Restrict all secret files
   to the service account. Keep the builder signing key on the publishing machine.
3. Review [the build grants](examples/build.sh). They allow a loopback listener on
   port 8448 and public HTTPS to `s3.example.org`. Match the DNS and TLS grants
   to your endpoint. For remote clients, bind a reachable address and narrow the
   listener grant to it. Rebuild whenever the grants change. Hirsel supplies
   `Args` automatically.
4. From the repository directory, build and check the local configuration.

```sh
sh examples/build.sh
hirsel launcher run ./cache-server -- settings.json 65536 --check
```

The first argument is relative to the granted configuration directory. The second
bounds the file read in bytes. Unknown settings are rejected. The check loads the
TLS identity and policy and validates serving limits and signing roles. It exits
before opening the bucket, claiming a writer or binding a socket. It cannot
establish S3 access, a working TLS handshake or listener availability.

Start the server from the same directory with the same files.

```sh
hirsel launcher run ./cache-server -- settings.json 65536
```

## Connect a compiler

On the publishing machine, create an Ed25519 key once in a new private directory.
OpenSSL writes the public key in SubjectPublicKeyInfo format. The final 32 bytes
are the raw key used by the server and readers.

```sh
umask 077
openssl genpkey -algorithm ED25519 -outform DER -out builder.pk8
openssl pkey -inform DER -in builder.pk8 -pubout -outform DER |
  tail -c 32 | od -An -v -tx1 | tr -d ' \n'
```

Copy [reader.hdata](examples/reader.hdata) into
`${XDG_CONFIG_HOME:-$HOME/.config}/hirsel/config.hdata`, or merge its `cache`
field into your existing config. Set the HTTPS URL and the same public key as
`builders`. Supply `HIRSEL_DEPOT_READ` from the read token. On the publishing
machine also set `write_auth: Some(Bearer(Environment("HIRSEL_DEPOT_WRITE")))`
and `signing_key: Some("/absolute/path/to/builder.pk8")` in the Remote record.
Supply `HIRSEL_DEPOT_WRITE` from the write token. Run `hirsel cache info` to
inspect trust and scope. Adjust client transfer limits and server admission
limits together, leaving room for pack headers, signatures and indexes.

A normal build still compiles misses locally. The Depot stores signed outputs
and never runs a compiler or accepts build jobs.

## Settings

The JSON configuration fields are declared in `main.hirsel`. Set `listen`,
`backlog`, `server_name` and `certificates` for HTTPS. The certificate file
contains the PEM chain with the leaf first. The object client takes
`bucket_endpoint`, `bucket_region`, `bucket_name`, `bucket_prefix`,
`access_key_id`, `lanes`, `lane_bytes` and `object_ms`. Set `store_share`
for the objects@1 Store writer. Set `adopt_store` only when this server is
authorized to take over the writer's existing claim.

Set `builders` to a list of hexadecimal Ed25519 public keys. Each `trusted_testers`
entry has the form `{"key":"<64 hex digits>","tier":"ephemeral"}`. Keys must be
distinct across both lists. The tier (`ephemeral`, `sentinel` or `release`) is the highest
trust granted to that key, independent of the HTTP credential. An ephemeral tester can never
publish in `m/`. At least one list must contain a key. Builders own artifact catalogs and trusted testers
own test verdict catalogs. Clients use
the domain `hirsel.depot-verdict-scope.v2` for verdict catalogs. The Depot
treats a scope as an opaque digest; the client binds it to its `host:` or
`tool:` verify domain and namespace prefix. The Depot
checks the signing key against the key ID in the catalog path and requires
every pack reference to have that owner. It returns 403 before storage
admission if a builder signs a logical `Kind::TestVerdict` record or a trusted
tester signs an artifact record. The signing key determines the role, and the
scope digest partitions catalogs within that key's namespace. The compiler
verifies verdict evidence and provenance.

Add per-tenant credentials with `tenants`. Each entry is
`{"tenant":"<id>","credential":"<64 hex digits>"}`. `credential` is the
HMAC tag produced by `authority.token_tag` for the bearer token. Tenant IDs are
single validated path segments, and each credential can access only its own
`/t/<id>/` namespace. Tenant credentials cannot read or write `m/` or OIDC
`e/` namespaces. Keep the tags private alongside the other service
configuration.

Enable the static token grants with `static_read` and `static_write`. For
GitHub Actions OIDC, set `oidc` with `issuer`, `audience`, `jwks`,
`jwks_refresh_ms`, `repository_id`, `workflow` and `write_ref`. Set `jwks`
to a file under the granted directory. Install each new JWKS by atomically
replacing the file. The Depot rereads it at the configured interval and
refuses OIDC tokens if the refreshed file is unavailable or invalid. It
accepts RS256, ES256 and EdDSA with the corresponding JWK, and allows up to
15 seconds of forward skew on `nbf` and `iat`. ID tokens must include a nonempty `sub`,
`iat` and an unexpired `exp`. The workflow is the complete workflow path
without its `@ref` suffix and `repository_id` is the numeric repository ID.
A matching pull-request workflow is T1. Only a matching push on the configured
ref is T2.
Set `oidc` to null to disable it.

Set the admission limits `config_bytes`, `pack_bytes`, `catalog_bytes`,
`ledger_bytes`, `handler_bytes`, `connections`, `queue`, `upload_bytes`,
`connection_state_bytes` and `server_bytes` for the deployment.
`server_bytes` must satisfy `server_bytes >= connections * handler_bytes`
(checked at startup) and should include headroom above
`connections * handler_bytes` for per-connection framing buffers,
`connection_state_bytes`, active pack streams, and HTTP supervisor overhead;
otherwise concurrent connections exhaust `server_bytes` and close during the
TLS handshake. For example, serving 24 concurrent ranged pack fetches within
`build.root_limit = 1073741824` (1 GiB) and `MemoryMax=2G` uses
`connections: 24`, `handler_bytes: 20971520` (20 MiB),
`server_bytes: 536870912` (512 MiB, 32 MiB above `24 * 20 MiB`),
`pack_bytes: 16777216`, `upload_bytes: 67108864`, `store_share: 134217728`,
and `ledger_bytes: 2147483648`. `lanes` caps
concurrent pack transfers and deletions and must be at least two. The Depot
streams pack reads in chunks of up to 8 KiB and closes the HTTP connection
after the body. It admits one upload per
`max(pack_bytes, catalog_bytes)` bytes of `upload_bytes` before reading the
request body. A full admission or transfer queue returns 503. A catalog
write that would exceed `catalog_budget` returns 507. Set `catalog_ttl_ms`,
`ephemeral_ttl_ms`, `orphan_grace_ms` and `collect_ms` for retention.
Collection expires old catalogs and reclaims unreferenced objects after the
grace period, or at `ephemeral_ttl_ms` in `e/` if that is sooner. Set
`drain_ms` for the HTTP shutdown window.

## Verification

Run the package laws with `HIRSEL_MAX_JOBS=2 hirsel test . --all --locked
--grant Clock --grant Random --grant Tasks --grant Net -j 2`. The laws use HTTPS and a simulated S3 bucket through
the ordinary server handler and objects@1 Store path. The signed fixtures can
be regenerated with `python3 tests/write-fixtures.py`.

With Python 3 and OpenSSL installed, run the two integration checks.

```sh
python3 tests/startup.py
python3 tests/cross-client.py
```

The first builds the production entry point with the example grants and checks
temporary settings, including invalid policies. The second uses a simulated
bucket. A loopback relay observes the compiler's own authenticated uploads and
ranged reads. Fresh readers also connect over HTTPS directly. The test compares
executable bytes and the number of compiled units, and checks that a reader
without builder trust rebuilds locally.
