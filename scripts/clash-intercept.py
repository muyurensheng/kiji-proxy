#!/usr/bin/env python3
"""Send chatgpt.com and api.openai.com from every macOS app through Kiji.

Usage: scripts/clash-intercept.py on|off

Needs Clash Verge Rev in TUN mode. Other hosts never reach Kiji. "on" also trusts
the Kiji CA for TLS in the login keychain (macOS asks for approval) and removes
the Codex-only settings. Files are backed up, and a failed switch is rolled back.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

HOME = Path.home()
CLASH = HOME / "Library/Application Support/io.github.clash-verge-rev.clash-verge-rev"
CORE = "/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo"
CA = HOME / ".local/share/kiji-proxy-regex/certs/ca.crt"
HOSTS = ("chatgpt.com", "api.openai.com")
PROXY = "{name: Kiji, type: http, server: 127.0.0.1, port: 6079}"
# Kiji's own upstream connections must skip these rules, or they would loop.
RULES = [f"AND,((DOMAIN,{h}),(NOT,((PROCESS-NAME,kiji-proxy)))),Kiji" for h in HOSTS]
OPEN = urllib.request.build_opener(urllib.request.ProxyHandler({})).open

JS_BLOCK = (
    "  // >>> kiji >>>\n"
    '  config.proxies = (config.proxies || []).concat({ name: "Kiji", type: "http", server: "127.0.0.1", port: 6079 });\n'
    + f"  config.rules.unshift({', '.join(json.dumps(r) for r in RULES)});\n"
    "  // <<< kiji <<<\n"
)


def edit(text, anchor, block):
    if len(re.findall(anchor, text, re.M)) != 1:
        raise RuntimeError(f"Expected exactly one match for {anchor!r}")
    return re.sub(anchor, lambda m: m.group(0) + block, text, count=1, flags=re.M)


def without_kiji(script, runtime):
    script = re.sub(r"  // >>> kiji >>>\n.*?  // <<< kiji <<<\n", "", script, flags=re.S)
    drop = {f"- {PROXY}\n", *(f"- {r}\n" for r in RULES)}
    # Clash Verge rewrites the runtime file, so also match its own YAML style.
    runtime = re.sub(r"^- name: Kiji\n(?:  .*\n)+", "", runtime, flags=re.M)
    return script, "".join(x for x in runtime.splitlines(True) if x not in drop)


def with_kiji(script, runtime):
    # The existing rule that rejects QUIC is added later in the script, so it stays first.
    script = edit(script, r"^  config\.rules = config\.rules \|\| \[\];\n", JS_BLOCK)
    runtime = edit(runtime, r"^proxies:\n", f"- {PROXY}\n")
    quic = r"^- AND,\(\(NETWORK,UDP\),\(DST-PORT,443\)\),REJECT\n"
    return script, edit(runtime, quic, "".join(f"- {r}\n" for r in RULES))


def reload_clash(path):
    text = path.read_text(encoding="utf-8")
    value = lambda key: (re.search(rf"^{key}: *(.*)$", text, re.M) or [None, ""])[1].strip("'\" ")
    request = urllib.request.Request(
        f"http://{value('external-controller')}/configs", method="PUT",
        # The Clash service may load files only from its own directory, so send the text.
        data=json.dumps({"payload": text}).encode(),
        headers={"Authorization": f"Bearer {value('secret')}", "Content-Type": "application/json"},
    )
    try:
        OPEN(request, timeout=20).close()
    except urllib.error.HTTPError as error:
        raise RuntimeError(f"Clash refused to reload: {error.read().decode(errors='replace')[:300]}") from error


def issuer(host):
    """Issuer that a normal client sees. Clash TUN routes this connection."""
    out = subprocess.run(["openssl", "s_client", "-connect", f"{host}:443", "-servername", host],
                         input=b"", capture_output=True, timeout=20).stdout
    out = subprocess.run(["openssl", "x509", "-noout", "-issuer"], input=out, capture_output=True).stdout
    return out.decode(errors="replace").strip()


def routed():
    return all("Kiji Local Proxy CA" in issuer(h) for h in HOSTS)


def trust_ca():
    verify = ["security", "verify-cert", "-c", str(CA), "-p", "ssl"]
    if subprocess.run(verify, capture_output=True).returncode == 0:
        return
    print("macOS will ask you to approve the Kiji CA for this user account.")
    subprocess.run(["security", "add-trusted-cert", "-r", "trustRoot", "-p", "ssl",
                    "-k", str(HOME / "Library/Keychains/login.keychain-db"), str(CA)], check=True)


def check_codex():
    """Codex must accept the CA from the keychain before its own settings go away."""
    with tempfile.TemporaryDirectory() as tmp:
        os.symlink(HOME / ".codex/auth.json", f"{tmp}/auth.json")
        Path(tmp, ".env").write_text("".join(f"{k}=http://127.0.0.1:6079\n" for k in ("HTTPS_PROXY", "https_proxy")))
        env = {k: v for k, v in os.environ.items() if k not in ("SSL_CERT_FILE", "CODEX_CA_CERTIFICATE")}
        proc = subprocess.Popen(["codex", "app-server"], env={**env, "CODEX_HOME": tmp}, text=True,
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        for message in ({"id": 1, "method": "initialize", "params": {"clientInfo": {"name": "kiji", "version": "1"}}},
                        {"method": "initialized"}, {"id": 2, "method": "account/rateLimits/read"}):
            proc.stdin.write(json.dumps(message) + "\n")
        proc.stdin.flush()
        time.sleep(15)
        proc.kill()
        replies = [json.loads(x) for x in proc.stdout.read().splitlines() if x.startswith("{")]
    if not any(r.get("id") == 2 and "result" in r for r in replies):
        raise RuntimeError("Codex could not connect through Kiji with the keychain CA. Nothing was switched.")


def switch(on):
    script, runtime = CLASH / "profiles/Script.js", CLASH / "clash-verge.yaml"
    old = [p.read_text(encoding="utf-8") for p in (script, runtime)]
    new = without_kiji(*old)
    if on:
        new = with_kiji(*new)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    for path in (script, runtime):
        shutil.copy2(path, f"{path}.kiji-bak-{stamp}")
    try:
        for path, text in zip((script, runtime), new):
            path.write_text(text, encoding="utf-8")
        test = subprocess.run([CORE, "-t", "-d", str(CLASH), "-f", str(runtime)], capture_output=True, text=True)
        if test.returncode:
            raise RuntimeError("Clash rejected the configuration: " + test.stdout[-300:])
        reload_clash(runtime)
        time.sleep(2)
        if routed() != on:
            raise RuntimeError("The OpenAI hosts are not routed as expected.")
    except Exception:
        for path, text in zip((script, runtime), old):
            path.write_text(text, encoding="utf-8")
        print("Restored the Clash files.", file=sys.stderr)
        try:
            reload_clash(runtime)
        except (OSError, RuntimeError) as error:
            print(f"Reload failed too, so restart Clash Verge: {error}", file=sys.stderr)
        raise


def main():
    if sys.argv[1:] not in (["on"], ["off"]):
        sys.exit(__doc__)
    if sys.argv[1] == "off":
        switch(False)
        subprocess.run(["security", "remove-trusted-cert", str(CA)])
        print("Off. OpenAI traffic now goes out WITHOUT masking.")
        return
    try:
        OPEN("http://127.0.0.1:6078/health", timeout=5).close()
    except urllib.error.HTTPError:
        pass  # Running. It answers 503 when no ONNX model is installed.
    trust_ca()
    check_codex()
    switch(True)
    subprocess.run([sys.executable, str(Path(__file__).with_name("clean-agent-config.py"))])
    print("On. Every app now reaches " + " and ".join(HOSTS) + " through Kiji.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        sys.exit(f"Error: {error}")
