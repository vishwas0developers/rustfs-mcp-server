# RustFS MCP server (read-only by default)

## Source

- Repository: https://github.com/rustfs/mcp (push URL disabled)
- Version: release tag `v0.9.6`, commit `8c8fc8c188e2339b120aa659bb4be776ec236eba`, our branch `workspace-custom`. `origin` is our fork; pushing to `upstream` is disabled
- Local changes: `--help` no longer prints credential values (`src/config.rs`); certificate pinning (`src/tls_pin.rs`); `launch.js`, `tests/stage_read.py`, `.env.example`, this file.

## Build

    cargo build --release --locked

Binary: `target\release\rustfs-mcp.exe`. Cargo is at `<cargo bin folder>`.

## Configure and launch

Copy `.env.example` to `.env` and fill it in, then:

    node --env-file=<server-mcp>\rustfs-mcp-server\.env <server-mcp>\rustfs-mcp-server\launch.js

Unless `RUSTFS_MCP_WRITE=true` (see "Write mode"), `launch.js` passes `--read-only` and keeps the admin tools off. A variable already set in the parent process wins over `.env`.
Do not start the bare `.exe` against a real server: it is **not** read-only by default.
Never pass keys as command-line arguments. Do not set `RUST_LOG` to a global `debug` or `trace`: the AWS libraries can then log signed headers, session token included.
Without a pin the S3 client honours `HTTP_PROXY`/`HTTPS_PROXY`.

## Certificate

Verification is always on and there is no switch to disable it.

### Pinned certificate (used by `launch.js`)

The server's certificate is self-signed with `CA:TRUE`, which normal verification rejects, so it is pinned. Get its SHA-256 on the server itself (not over the network connection you are trying to protect):

    openssl x509 -in rustfs_cert.pem -noout -fingerprint -sha256

Put the value (64 hex digits, colons allowed) in `.env` as `RUSTFS_MCP_TLS_FINGERPRINT`.

- Only a connection whose leaf certificate has exactly this hash is accepted, and the server must prove it holds the private key (TLS 1.2 and 1.3 signatures are verified). The check happens in the handshake, before any HTTP request.
- The pin replaces the chain, `CA:TRUE`, hostname and expiry checks, and `SSL_CERT_FILE` is not consulted. After the server certificate is renewed, update the value.
- `HTTP_PROXY`, `HTTPS_PROXY` and `ALL_PROXY` are ignored: the connection goes straight to the endpoint. A network that only allows a proxy will not work.
- Connections are HTTP/1.1.
- The server refuses to start if the value is empty or malformed, or `AWS_ENDPOINT_URL` is not `https://`. `launch.js` also refuses to start without it.

### Without a pin (bare binary only)

Normal verification applies. For a private CA, or a self-signed certificate that is **not** `CA:TRUE`, name its PEM file in `SSL_CERT_FILE`; only that file is then trusted. The subject alternative names must contain the address in `AWS_ENDPOINT_URL` (`IP:` entry for an IP address).

## Tools served in the read stage (45)

- Buckets: `list_buckets`, `head_bucket`, `get_bucket_{accelerate_configuration,acl,cors,encryption,lifecycle,location,lock_configuration,logging,notification,ownership_controls,policy,policy_status,replication,replication_metrics,replication_reset_status,request_payment,tagging,versioning,website}`, `get_public_access_block`
- Objects: `list_objects`, `list_objects_v1`, `list_object_versions`, `list_multipart_uploads`, `list_parts`, `head_object`, `get_object` (in-memory `read` mode only), `get_object_{acl,attributes,legal_hold,retention,tagging}`, `select_object_content`, `listen_bucket_notifications`
- Vectors: `list_vector_buckets`, `list_vector_indexes`, `list_vectors`, `list_vector_resource_tags`, `get_vector_bucket`, `get_vector_bucket_policy`, `get_vector_index`, `get_vectors`, `query_vectors`

Everything else is hidden from the tool list and refused on call. `RUSTFS_MCP_ALLOWED_BUCKETS` additionally limits the buckets and hides the vector tools.

## Policy for the access key

The server's read-only mode is a second line; give the key a read-only policy in RustFS so the server itself refuses writes.
To limit buckets, replace `*` in the two `Resource` lines. Tools whose action is not listed (for example ACL, CORS, vectors) answer AccessDenied.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "s3:ListAllMyBuckets", "s3:GetBucketLocation", "s3:ListBucket", "s3:ListBucketVersions",
        "s3:ListBucketMultipartUploads", "s3:GetBucketVersioning", "s3:GetBucketPolicy",
        "s3:GetBucketTagging", "s3:GetBucketNotification", "s3:GetBucketObjectLockConfiguration",
        "s3:GetLifecycleConfiguration", "s3:GetEncryptionConfiguration", "s3:GetReplicationConfiguration"
      ],
      "Resource": ["arn:aws:s3:::*"]
    },
    {
      "Effect": "Allow",
      "Action": [
        "s3:GetObject", "s3:GetObjectVersion", "s3:GetObjectTagging", "s3:GetObjectRetention",
        "s3:GetObjectLegalHold", "s3:ListMultipartUploadParts"
      ],
      "Resource": ["arn:aws:s3:::*/*"]
    }
  ]
}
```

This policy has not yet been applied to the real server.

## Test

    cargo test --locked
    python tests\stage_read.py

Both need `openssl` on PATH (Git Bash provides it; `cargo test` uses it for the pinning test). `stage_read.py` also needs `node` and a release build. Tests use only 127.0.0.1.

## Write mode

Each switch is on only when its value is `true` (any letter case).

| Variable | Effect |
|---|---|
| `RUSTFS_MCP_WRITE` | Drops `--read-only` and turns on the admin **read** tools (`launch.js` only). `RUSTFS_MCP_READ_ONLY=true`, if set, still wins |
| `RUSTFS_MCP_DELETE` | Also serves `delete_*`, `abort_*`, `untag_vector_resource`, `put_bucket_lifecycle` (it can expire objects) and the admin tools that change something. Without it they are hidden and refused by the server |
| `RUSTFS_MCP_LOCAL_DIR` | The only directory for local files: an existing absolute path |

`RUSTFS_MCP_DELETE` and `RUSTFS_MCP_LOCAL_DIR` are enforced by the binary itself; without `launch.js` it is still not read-only by default.

## Before switching writes on

- Set `RUSTFS_MCP_LOCAL_DIR` to a new, empty folder used for nothing else. Without it every call that names a local path is refused (`upload_file`, `upload_part`, `get_object` download, `get_object_torrent`, admin archive imports and exports).
- Paths must be absolute and, after links and junctions are resolved, inside that folder. `..`, UNC and `\\?\` paths, `file:stream` names, names ending in a dot or space and names starting with `.env` are refused. A download never replaces an existing file, and its parent folder must already exist.
- The check cannot see a hard link to a file elsewhere, or a folder swapped for a junction between the check and the use. Keep untrusted programs out of the folder.
- Write mode still overwrites stored data: uploads and copies replace objects, and `put_*` replaces settings (suspending versioning included). Only deleting and aborting need `RUSTFS_MCP_DELETE`.
- Admin reads return whatever the server answers, configuration included.
- Replace the read-only key policy below with one that grants only the writes you want.
