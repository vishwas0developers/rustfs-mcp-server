# RustFS MCP server: read stage

## Source

- Repository: https://github.com/rustfs/mcp (push URL disabled)
- Version: release tag `v0.9.6`, commit `8c8fc8c188e2339b120aa659bb4be776ec236eba`, local branch `local`
- Local changes: `--help` no longer prints credential values (`src/config.rs`); `launch.js`, `tests/stage_read.py`, `.env.example`, this file.

## Build

    cargo build --release --locked

Binary: `target\release\rustfs-mcp.exe`. Cargo is at `<cargo bin folder>`.

## Configure and launch

Copy `.env.example` to `.env` and fill it in, then:

    node --env-file=<server-mcp>\rustfs-mcp-server\.env <server-mcp>\rustfs-mcp-server\launch.js

`launch.js` always passes `--read-only` and keeps the admin tools off. A variable already set in the parent process wins over `.env`.
Do not start the bare `.exe` against a real server: it is **not** read-only by default.
Never pass keys as command-line arguments. Do not set `RUST_LOG` to a global `debug` or `trace`: the AWS libraries can then log signed headers, session token included.
The S3 client honours `HTTP_PROXY`/`HTTPS_PROXY`; set `NO_PROXY` to the server address if the machine has a proxy.

## Certificate

Verification is always on and there is no switch to disable it. Put the server certificate (or its private CA) in a PEM file and name it in `SSL_CERT_FILE`.
When it is set, only that file is trusted. The server certificate must satisfy both:

- its subject alternative names contain the exact address in `AWS_ENDPOINT_URL` (for an IP address, an `IP:` entry; the common name is ignored);
- it is **not** marked `CA:TRUE` if it is self-signed. `openssl req -x509` sets `CA:TRUE` by default and the client then refuses it (`CaUsedAsEndEntity`).

Check with `openssl x509 -in server.pem -noout -text` (look at "Basic Constraints" and "Subject Alternative Name"). If it fails, reissue it on the server:

    openssl req -x509 -newkey rsa:2048 -nodes -days 825 -subj "/CN=rustfs" \
      -keyout rustfs_key.pem -out rustfs_cert.pem \
      -addext "basicConstraints=critical,CA:FALSE" -addext "subjectAltName=IP:<server-ip>"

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

`stage_read.py` needs `openssl` and `node` on PATH (Git Bash provides `openssl`) and a release build. It uses only 127.0.0.1.

## Before switching writes on

Upload tools read any file this process can read (`src/s3_client/upload_file.rs`), including `.env`, and download tools write or overwrite any path (`src/s3_client/download_object.rs`). There is no directory limit. Read-only mode disables both; add a limit before enabling writes.
