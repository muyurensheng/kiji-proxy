#!/usr/bin/env bash
# Build a private, headless installation. The launcher runs from its own directory.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."

fail() { echo "Error: $*" >&2; exit 1; }
mode=onnx
case "$*" in
    "") ;;
    --regex-only) mode=regex ;;
    *) fail "Usage: $0 [--regex-only]" ;;
esac
dest=${KIJI_INSTALL_DIR:-"$HOME/.local/share/kiji-proxy-$mode"}
[[ "$dest" == /* && "$dest" != / && ! -L "$dest" ]] || fail "Use a dedicated absolute installation directory."
case "$(uname -s)-$(uname -m)" in
    Darwin-arm64|Darwin-x86_64) lib=libonnxruntime.1.24.2.dylib ;;
    Linux-x86_64) lib=libonnxruntime.so.1.24.2 ;;
    *) fail "Supported targets: macOS arm64/x86_64 and Linux x86_64." ;;
esac
for tool in make go cc openssl curl tar ranlib; do
    command -v "$tool" >/dev/null || fail "Missing command: $tool"
done
if [[ -e "$dest" ]]; then
    [[ -f "$dest/.install-mode" && $(cat "$dest/.install-mode") == "$mode" ]] ||
        fail "Directory already exists without a matching installation. Choose a new KIJI_INSTALL_DIR."
    [[ -s "$dest/certs/ca.key" && -s "$dest/certs/ca.crt" ]] ||
        fail "Missing CA files. Restore the original pair or install in a fresh directory."
fi

detectors='"regex"'
if [[ "$mode" == onnx ]]; then
    for file in model/quantized/{model.onnx,tokenizer.json,label_mappings.json,config.json,crf_transitions.json,spm.model}; do
        if [[ ! -s "$file" ]] || head -c 64 "$file" | grep -q 'version https://git-lfs'; then
            fail "Missing model data in $file. Run git lfs pull --include='model/quantized/**' or explicitly select --regex-only for the smoke test."
        fi
    done
    for file in model/quantized/*; do
        [[ "$file" == */model_manifest.json ]] && continue
        hash=$(openssl dgst -sha256 "$file" | awk '{print $NF}')
        grep -A1 "\"path\": \"${file##*/}\"" model/quantized/model_manifest.json | grep -q "\"$hash\"" ||
            fail "SHA-256 mismatch for $file. Download the model again."
    done
    detectors='"onnx", "regex"'
else
    echo "Warning: regex-only mode detects configured patterns only. No ONNX protection." >&2
fi

make setup-tokenizers
[[ -s build/tokenizers/libtokenizers.a ]] || fail "Tokenizers setup failed."
mkdir -p "$(dirname "$dest")"
stage=$(mktemp -d "$dest.tmp.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
CGO_ENABLED=1 CGO_LDFLAGS="\"-L$PWD/build/tokenizers\"" go build -o "$stage/kiji-proxy" ./src/backend
"$stage/kiji-proxy" -version

if [[ "$mode" == onnx ]]; then
    runtime=${ONNXRUNTIME_SHARED_LIBRARY_PATH:-"build/$lib"}
    if [[ ! -s "$runtime" ]]; then
        command -v uv >/dev/null || fail "Install uv or set ONNXRUNTIME_SHARED_LIBRARY_PATH."
        uv venv --python 3.13 "$stage/venv"
        uv pip install --python "$stage/venv/bin/python" --no-deps onnxruntime==1.24.2
        runtime=$(find "$stage/venv" -name "$lib" -print -quit)
    fi
    [[ -s "$runtime" ]] || fail "Cannot locate $lib."
    cp "$runtime" "$stage/$lib"
    cp -R model/quantized "$stage/model"
fi

cat > "$stage/config.json" <<EOF
{
  "ListenHost": "127.0.0.1",
  "ProxyPort": ":6078",
  "serve_ui": false,
  "Database": {"Path": "data/kiji.db"},
  "Logging": {"LogRequests": false, "LogResponses": false, "LogVerbose": false, "LogPIIChanges": false},
  "Proxy": {
    "transparent_enabled": true,
    "proxy_port": ":6079",
    "ca_path": "certs/ca.crt",
    "key_path": "certs/ca.key",
    "enable_pac": false
  },
  "ONNXModelDirectory": "model",
  "detectors": [$detectors],
  "custom_regexes": $(cat scripts/local-patterns.json)
}
EOF

install -m 700 scripts/start-local.sh "$stage/start"

if [[ ! -e "$dest" ]]; then
    mkdir -m 700 "$dest"
fi
mkdir -p "$dest/data" "$dest/certs"
key="$dest/certs/ca.key"
crt="$dest/certs/ca.crt"
if [[ ! -e "$key" && ! -e "$crt" ]]; then
    # The Go certificate manager reads RSA keys in PKCS#1 format.
    openssl genrsa -out "$stage/key.pem" 3072
    if grep -q 'BEGIN RSA PRIVATE KEY' "$stage/key.pem"; then
        mv "$stage/key.pem" "$stage/ca.key"
    else
        openssl rsa -traditional -in "$stage/key.pem" -out "$stage/ca.key"
    fi
    cat > "$stage/ca.cnf" <<'EOF'
[req]
prompt = no
distinguished_name = subject
x509_extensions = ca
[subject]
CN = Kiji Local Proxy CA
[ca]
basicConstraints = critical,CA:true,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
EOF
    openssl req -new -x509 -sha256 -days 3650 -key "$stage/ca.key" -config "$stage/ca.cnf" -out "$stage/ca.crt"
    mv "$stage/ca.key" "$key"
    mv "$stage/ca.crt" "$crt"
fi
[[ -s "$key" && -s "$crt" ]] || fail "Incomplete CA pair. Restore both files before reinstalling."
chmod 600 "$key"
grep -q 'BEGIN RSA PRIVATE KEY' "$key" || fail "Expected a PKCS#1 RSA key."
openssl verify -CAfile "$crt" "$crt"
openssl rsa -in "$key" -pubout > "$stage/key.pub"
openssl x509 -in "$crt" -pubkey -noout > "$stage/cert.pub"
cmp -s "$stage/key.pub" "$stage/cert.pub" || fail "CA certificate and key do not match."
echo "$mode" > "$dest/.install-mode"
if [[ ! -e "$dest/config.json" ]]; then mv "$stage/config.json" "$dest/config.json"; fi
if [[ "$mode" == onnx ]]; then
    if [[ -d "$dest/model" ]]; then
        [[ ! -e "$dest/model.previous" ]] || fail "Review model.previous before upgrading."
        mv "$dest/model" "$dest/model.previous"
        mv "$stage/model" "$dest/model"
        mv "$dest/model.previous" "$stage/old-model"
    else
        mv "$stage/model" "$dest/model"
    fi
    mv -f "$stage/$lib" "$dest/$lib"
fi
mv -f "$stage/kiji-proxy" "$stage/start" "$dest/"
printf 'Installed: %s\nStart: "%s/start"\nClient CA: %s\n' "$dest" "$dest" "$crt"
