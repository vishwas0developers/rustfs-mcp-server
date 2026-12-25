// Read-stage launcher: node --env-file=.env launch.js
// The binary reads only process variables; read-only and admin-off are fixed here, not left to .env.
const { spawn } = require('node:child_process')
const path = require('node:path')

// Without a pin the binary would fall back to normal verification; this launcher does not allow that.
if (!process.env.RUSTFS_MCP_TLS_FINGERPRINT) {
  console.error('launch.js: set RUSTFS_MCP_TLS_FINGERPRINT in .env (see SETUP.md)')
  process.exit(1)
}

const binary = path.join(__dirname, 'target', 'release', process.platform === 'win32' ? 'rustfs-mcp.exe' : 'rustfs-mcp')
spawn(binary, ['--read-only'], {
  cwd: __dirname,
  stdio: 'inherit',
  env: { ...process.env, RUSTFS_MCP_ENABLE_ADMIN: 'false' },
}).on('exit', (code) => process.exit(code ?? 1))
