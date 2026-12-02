# Hirsel cache server

An HTTPS depot for signed Hirsel compiler artifacts. The server verifies each
upload independently, including its Ed25519 seal, section and row bounds,
and stored payload hashes. A catalog can reference only admitted packs from
its own builder, with the size and index offset recorded during admission.

| Resource | Read | Write |
| --- | --- | --- |
| `/p/<sha256>` | GET, byte Range, HEAD | PUT with `If-None-Match: *` |
| `/c/<keyid>/<scope>` | GET, byte Range, HEAD | PUT with `If-None-Match: *` to create or `If-Match: <etag>` to replace |

Both resources return a strong ETag and honor `If-None-Match` on reads. The
server returns 412 for a failed write precondition. Every depot operation needs a
bearer credential. Only the write grant can upload. A signing key proves
the pack's origin separately from the request's bearer credential.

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

Set `builders` to the allowed Ed25519 public keys as hexadecimal strings.
Enable the static token grants with `static_read` and `static_write`. For
GitHub Actions OIDC, set `oidc` with `issuer`, `audience`, `jwks`,
`repository_id`, `workflow` and `write_ref`. The JWKS file is a pinned,
operator-provided snapshot. The workflow is the complete workflow path
without its `@ref` suffix. A matching pull-request workflow has read
authority. Only a matching push on the configured ref has write authority.
Set `oidc` to null to disable it.

Set the admission limits `config_bytes`, `pack_bytes`, `catalog_bytes`,
`ledger_bytes`, `handler_bytes`, `connections`, `queue`, `connection_state_bytes` and `server_bytes`
for the deployment. Set `catalog_ttl_ms`, `catalog_budget`,
Set `drain_ms` for the HTTP shutdown window.
`orphan_grace_ms` and `collect_ms` for retention. Collection expires old
catalogs and reclaims unreferenced objects after the grace period.

## Verification

Run the package laws with `HIRSEL_JOBS=2 hirsel test . --locked --backend
cranelift,llvm -j 2`. The laws use HTTPS and a simulated S3 bucket through
the ordinary server handler and objects@1 Store path. The signed fixtures can
be regenerated with `python3 tests/write-fixtures.py`.

Run `python3 tests/cross-client.py` with the signed depot compiler from
`9eddcc7c` or later and OpenSSL available. The proof
runs the compiler's writer and a fresh reader. Its loopback relay adds the
fixture bearer token because that compiler revision has no bearer option.
The relay preserves the compiler's requests and the Place's status codes and
bytes.
