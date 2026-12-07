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
| `/m/p/<sha256>`, `/e/<ns>/p/<sha256>` | GET, byte Range, HEAD | PUT with `If-None-Match: *` |
| `/m/c/<keyid>/<scope>`, `/e/<ns>/c/<keyid>/<scope>` | GET, byte Range, HEAD | PUT with `If-None-Match: *` to create or `If-Match: <etag>` to replace |

`<ns>` is one or more `/`-separated segments. Every segment matches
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

A T1 client sets its cache namespace to `<repository_id>/<n>`. Test verdicts
carry the tier of the namespace they are written to: `Sentinel` in `m/` and
`Ephemeral` in `e/`. Any other verdict tier returns 403. Objects in `e/`
expire `ephemeral_ttl_ms` after a catalog was saved or a pack was last uploaded or listed.
Choose a positive interval of at most seven days (604800000 ms). Reads and write
preconditions treat expired objects as absent even before collection. An expired pack must
be uploaded again before another catalog can list it. Within a running server, retention
continues to advance on the monotonic clock if the wall clock moves back.

## Running

Build an executable with `hirsel build . -o cache-server` and supply the
following grants at build time or through an operator-owned manifest.

- `Args`, `Clock`, `Random`, `Tasks`, `Process` and `Stderr`.
- One directory grant for public configuration and certificate files.
- Net grants for the configured listener, object endpoint DNS and HTTPS
  connection.
- Named Secret grants `tls_key` for the TLS private key with `tls_serve`,
  `object_key` for the S3 signing root with `kdf`, and `read_token` and
  `write_token` with `mac`. Supply bearer bytes through file or environment
  bindings. Use independently generated tokens for the two grants.

Pass the configuration file path, relative to the granted directory, and its
maximum size in bytes as the executable's two arguments. The object storage
prefix identifies one depot. Give each independent depot a distinct prefix.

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
publish in `m/`. Either list may be empty. Builders own artifact catalogs and trusted testers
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

Run the package laws with `HIRSEL_JOBS=2 hirsel test . --locked --backend
cranelift,llvm -j 2`. The laws use HTTPS and a simulated S3 bucket through
the ordinary server handler and objects@1 Store path. The signed fixtures can
be regenerated with `python3 tests/write-fixtures.py`.

Run `python3 tests/cross-client.py` with the FORMAT 2 depot compiler from
`90eaf1ed` or later and OpenSSL available. The proof
runs the compiler's writer and a fresh reader. Its loopback relay adds the
fixture bearer token.
The relay preserves the compiler's requests and the Place's status codes and
bytes.
