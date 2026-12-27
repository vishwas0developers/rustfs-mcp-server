// Launcher: node --env-file=.env launch.js
// The binary reads only process variables. Read-only with admin off unless RUSTFS_MCP_WRITE=true;
// RUSTFS_MCP_ENABLE_ADMIN from .env is ignored.
const { spawn } = require('node:child_process')
const path = require('node:path')

// Without a pin the binary would fall back to normal verification; this launcher does not allow that.
if (!process.env.RUSTFS_MCP_TLS_FINGERPRINT) {
  console.error('launch.js: set RUSTFS_MCP_TLS_FINGERPRINT in .env (see SETUP.md)')
  process.exit(1)
}

const binary = path.join(__dirname, 'target', 'release', process.platform === 'win32' ? 'rustfs-mcp.exe' : 'rustfs-mcp')
const on = (name) => (process.env[name] ?? '').toLowerCase() === 'true'
const write = on('RUSTFS_MCP_WRITE')
spawn(binary, write ? [] : ['--read-only'], {
  cwd: __dirname,
  stdio: 'inherit',
  // In write mode the admin reads come on; the server serves admin writes only with delete on.
  env: {
    ...process.env,
    RUSTFS_MCP_ENABLE_ADMIN: String(write),
    RUSTFS_MCP_DELETE: String(write && on('RUSTFS_MCP_DELETE')),
  },
}).on('exit', (code) => process.exit(code ?? 1))
