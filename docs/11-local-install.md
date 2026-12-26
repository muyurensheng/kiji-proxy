# Install the local Kiji proxy from source

Build the Go backend for one user on macOS (Apple Silicon or Intel) or Linux (x86-64). The installer creates a launcher, JSON configuration and a private TLS certificate authority (CA). It leaves system trust, shell startup files and system proxy settings unchanged. The service runs in the background without Electron or a web UI.

## 1. Choose an installation

Run commands from the repository root as your normal user. Install Go 1.26 or later, Bash, Make, a C compiler with CGO support, ranlib, curl, tar and OpenSSL. On macOS, Xcode Command Line Tools provide the native build tools. The first build downloads Go modules and the native tokenizers library.

### Quick local smoke test

Use this path to verify compilation, TLS and routing without downloading a model. **Only the configured patterns are detected.** The supplied rules in `scripts/local-patterns.json` cover all 26 model labels with mainland China formats. Names, companies and addresses are matched in Chinese only. Card verification codes and expiry dates need a keyword or an adjacent card number and are reported as `SECURITYTOKEN`. Chinese names, companies and addresses without a field name or a recognizable structure can go undetected. Use synthetic data only.

```bash
./scripts/install-local.sh --regex-only
KIJI="$HOME/.local/share/kiji-proxy-regex"
"$KIJI/start"
```

### Full ONNX installation

Install Git LFS and uv. The quantized model alone is about 1.1 GB. Allow space for both the checkout and installed copy. The configured Git remote must serve the LFS objects.

```bash
git lfs pull --include='model/quantized/**'
./scripts/install-local.sh
KIJI="$HOME/.local/share/kiji-proxy-onnx"
"$KIJI/start"
```

The installer rejects missing assets, Git LFS pointers and files that do not match `model_manifest.json`. It uses the project's ONNX Runtime 1.24.2 library from `build/` when present. Otherwise it uses uv with Python 3.13 to obtain the runtime. To supply an existing native library, set `ONNXRUNTIME_SHARED_LIBRARY_PATH` to its absolute path before installing.

For a custom location, set `KIJI_INSTALL_DIR` to a new absolute directory before installing and use that path as `KIJI` below. Keep the two modes separate. Stop one before starting the other because they use the same ports.

### Background service and local logs

The launcher returns after the transparent listener starts. Running it again reports the existing PID. Closing the terminal leaves the proxy running. It does not start automatically after a reboot.

```bash
"$KIJI/start" status
tail -f "$KIJI/logs/proxy.log"
# Ctrl+C stops tail only.
"$KIJI/start" stop
"$KIJI/start"
```

The launcher appends warnings, errors, listener startup and protected WebSocket connection events to `logs/proxy.log` (mode 0600). Filtering uses text patterns. Treat diagnostics as sensitive. Stop the service before archiving or clearing this file. The launcher tracks its process in `data/proxy.pid`. If startup fails, inspect the log for port conflicts and configuration errors.

## 2. Verify locally

Set `KIJI` to your installation directory. These commands assume the default ports.

```bash
KIJI="$HOME/.local/share/kiji-proxy-regex"   # Change to kiji-proxy-onnx for the full install.
openssl x509 -in "$KIJI/certs/ca.crt" -noout -subject -dates -fingerprint -sha256
curl --noproxy '*' -fsS http://127.0.0.1:6078/api/pii/check \
  -H 'Content-Type: application/json' \
  -d '{"message":"Contact alice@example.com"}'
```

Look for `"pii_found":true` and a replacement in `masked_message`. The diagnostic response also includes the original value in the mapping. Avoid using real personal information.

For ONNX, run `curl --noproxy '*' -fsS http://127.0.0.1:6078/health` and confirm `model_healthy` is true before using real traffic. A successful email test alone verifies only the pattern. In regex-only mode the backend still checks for a model at startup, so an ONNX warning and HTTP 503 from this health probe are expected.

To verify CONNECT, hostname validation and TLS trust without sending a prompt, use OpenSSL with proxy support.

```bash
openssl s_client -proxy 127.0.0.1:6079 -connect chatgpt.com:443 \
  -servername chatgpt.com -verify_hostname chatgpt.com \
  -CAfile "$KIJI/certs/ca.crt" -verify_return_error </dev/null
```

Expect `Verify return code: 0 (ok)` or `Verification: OK`. The proxy issues a host certificate on demand. This handshake ends before any application request.

## 3. Route one Codex process

Use a client that already has its own login. Check that `NO_PROXY` and `no_proxy` do not bypass the target host. The environment below applies only to this invocation. This step contacts the live provider.

```bash
HTTP_PROXY=http://127.0.0.1:6079 \
HTTPS_PROXY=http://127.0.0.1:6079 \
CODEX_CA_CERTIFICATE="$KIJI/certs/ca.crt" \
codex exec "Reply with OK"
```

Check `"$KIJI/logs/proxy.log"` for `[WebSocket] Protected connection established`. This confirms WSS routing. Check [Codex WebSocket support and SSE fallback](09-coding-agents.md#codex-websocket-support-and-sse-fallback) for supported events and limitations. A client configured with `supports_websockets = false` uses SSE.

### Route every Codex process

Codex loads `~/.codex/.env` at startup, and these values override the shell environment. Codex ignores `CODEX_*` names in this file, so use `SSL_CERT_FILE` with a bundle of the system roots and the Kiji CA:

```bash
cat /etc/ssl/cert.pem "$KIJI/certs/ca.crt" > "$KIJI/codex-ca-bundle.pem"
cat >> ~/.codex/.env <<EOF
# >>> kiji >>>
HTTP_PROXY=http://127.0.0.1:6079
HTTPS_PROXY=http://127.0.0.1:6079
ALL_PROXY=http://127.0.0.1:6079
http_proxy=http://127.0.0.1:6079
https_proxy=http://127.0.0.1:6079
all_proxy=http://127.0.0.1:6079
NO_PROXY=localhost,127.0.0.1,::1
no_proxy=localhost,127.0.0.1,::1
SSL_CERT_FILE=$KIJI/codex-ca-bundle.pem
# <<< kiji <<<
EOF
```

Codex cannot connect while Kiji is stopped. To remove Kiji settings from Codex, Claude Code and DeepSeek Harness, run `scripts/clean-agent-config.py`. Add `--dry-run` to list the changes first.

### Route every macOS app with Clash Verge

With Clash Verge Rev in TUN mode, `scripts/clash-intercept.py on` sends only `chatgpt.com` and `api.openai.com` through Kiji, for every app. It trusts the Kiji CA in the login keychain and replaces the Codex settings above. On `chatgpt.com`, only the Codex endpoint is masked. ChatGPT web and desktop chats pass through unchanged. Tools that do not use the macOS keychain, such as Python and Node.js, need the CA through `SSL_CERT_FILE` or `NODE_EXTRA_CA_CERTS`. Run `scripts/clash-intercept.py off` to undo it.

## 4. Configure and maintain the installation

| Path under the installation | Purpose |
| --- | --- |
| `start` | Starts the binary with an isolated home and environment. Use this launcher so relative paths resolve correctly. |
| `config.json` | Edit `ProxyPort` for the API and `Proxy.proxy_port` for CONNECT. Use strings such as `":6079"`. Keep `ListenHost` on loopback and PAC disabled. Restart after editing. |
| `certs/ca.crt` | Public CA certificate for clients that should trust this proxy. |
| `certs/ca.key` | Private RSA signing key, mode 0600. Never share, import into clients or commit this file. |
| `data/kiji.db` | Local SQLite data. Treat it as sensitive because it can contain original values and mappings. |
| `data/Library/Application Support/Kiji Privacy Proxy/pii_profiles.json` (macOS) or `data/pii_profiles.json` (Linux) | The first run seeds profiles from `custom_regexes`. Later changes to `config.json` or `scripts/local-patterns.json` do not update existing profiles. Merge new rules into this file. Stop the proxy and back up this file before editing existing profiles. |

- **Port busy** — Stop the conflicting process or change the port in the config and matching client commands.
- **Upgrade** — Stop with `"$KIJI/start" stop`. Re-run the same install command and destination. The installer replaces the binary, launcher and applicable model assets while preserving the config, data and CA.
- **CA missing or invalid** — Restore the matching certificate and key from a protected backup, or install in a fresh directory and point clients at the new certificate. Do not disable TLS verification.
- **Uninstall** — Stop the service, remove any client references to the certificate and proxy, then remove only the dedicated installation directory after reviewing the data you want to keep.
