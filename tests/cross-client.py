"""Observe signed uploads and ranged reads from the installed Hirsel compiler.

The loopback relay records HTTP outcomes and forwards the client's own credentials.
"""
import base64
from contextlib import contextmanager
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import ssl
import subprocess
import tempfile
import threading

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = "hirsel.ai/cache_server"


def hirsel(*args, cwd, env=None, capture=False, run_guest=False):
    command = ["hirsel", *map(str, args)]
    if run_guest:
        command = ["/bin/sh", "-c", 'exec "$@" 3>/dev/null 4>/dev/null', "hirsel", *command]
    result = subprocess.run(
        command, cwd=cwd, env=env, text=True,
        stdout=subprocess.PIPE if capture else None,
    )
    if result.returncode:
        raise RuntimeError(f"Hirsel exited {result.returncode}\n{result.stdout or ''}")
    return result.stdout


def launch(scratch):
    package = scratch / "server"
    package.mkdir()
    for path in [*ROOT.glob("*.hirsel"), ROOT / "hirsel.hdata", ROOT / "hirsel.lock"]:
        if path.name != "main.hirsel":
            shutil.copy(path, package)
    shutil.copytree(ROOT / "tests", package / "tests")
    harness = ("fixtures.hirsel", "laws.hirsel", "cross-server.hirsel")
    (package / "main.hirsel").write_text(
        "\n".join((ROOT / "tests" / name).read_text() for name in harness)
    )
    executable = package / "cache-server"
    hirsel(
        "build", ".", "--locked", "--entry", f"{PACKAGE}@1/main/cross_server",
        "--set", "build.root_limit=1073741824", "-o", executable.name,
        "--grant", "Clock", "--grant", "Random", "--grant", "Tasks", "--grant", "Stdout",
        "--grant", "Stdin", "--grant", "Net=Listen 127.0.0.1/32 1-65535",
        *(["--package-store", store] if (store := os.environ.get("PACKAGE_STORE")) else []), cwd=package,
    )
    return subprocess.Popen(
        [executable], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, start_new_session=True,
    )


@contextmanager
def relay(port, pem, trace):
    tls = ssl.create_default_context(cadata=pem)

    class Forward(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_):
            pass

        def forward(self):
            sock = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
            sock.connect()
            sock.sock = tls.wrap_socket(sock.sock, server_hostname="cache.test")
            try:
                fields = {
                    k: v for k, v in self.headers.items()
                    if k.lower() not in ("connection", "host")
                }
                body = self.rfile.read(int(self.headers.get("content-length", "0")))
                sock.request(self.command, self.path, body, fields)
                reply = sock.getresponse()
                data = reply.read()
                trace.append((self.command, self.path, self.headers.get("Range"), reply.status))
                self.send_response(reply.status)
                for name, value in reply.getheaders():
                    if name.lower() not in ("connection", "transfer-encoding", "content-length"):
                        self.send_header(name, value)
                if self.command == "HEAD":
                    self.send_header("Content-Length", reply.getheader("content-length", "0"))
                else:
                    self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            finally:
                sock.close()

        do_GET = forward
        do_HEAD = forward
        do_PUT = forward

    with ThreadingHTTPServer(("127.0.0.1", 0), Forward) as server:
        driver = threading.Thread(target=server.serve_forever)
        driver.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            driver.join()


def remote_config(slot, base, public, key=None):
    config = slot / "config" / "hirsel"
    config.mkdir(parents=True)
    trusted = f'["{public}"]' if public and key is None else "[]"
    signer = "None" if key is None else f"Some({json.dumps(str(key))})"
    write_auth = 'Some(Bearer(Environment("PROBE_WRITE")))' if key else "None"
    config.joinpath("config.hdata").write_text(
        f'user_v1.Config(routes: [], cache: Some(Remote(url: "{base}", '
        f'read_auth: Some(Bearer(Environment("PROBE_READ"))), write_auth: {write_auth}, '
        f'trusted: {trusted}, trusted_checkers: [], trusted_testers: [], verdict_epochs: [], signing_key: {signer}, settings: Some(RemoteSettings('
        'record_bytes: Some(16777216), blob_bytes: Some(268435456), work_bytes: Some(1073741824), drain_s: Some(30))))))\n'
    )


def compile_app(app, slot, *, command="run", publish=False, roots=None):
    env = dict(os.environ, PROBE_READ="fixture-reader", XDG_CACHE_HOME=str(slot / "cache"),
               XDG_STATE_HOME=str(slot / "state"), XDG_CONFIG_HOME=str(slot / "config"))
    env.pop("HIRSEL_CACHE_DIR", None)
    if roots:
        env.pop("SSL_CERT_DIR", None)
        env["SSL_CERT_FILE"] = str(roots)
    if publish:
        env["PROBE_WRITE"] = "fixture-writer"
    binary = slot / "exe"
    flags = ["--release", "--set", "build.root_limit=67108864"] if command == "release" else []
    if flags:
        command = "build"
    out = hirsel(
        command, ".", *flags, "--json", "-o", binary,
        cwd=app, env=env, capture=True, run_guest=command == "run",
    )
    result = json.loads(out)["result"]
    native = (result["build"] if command == "run" else result)["native"]
    return binary.read_bytes(), native["compiled"]


def prove(scratch, port, pem):
    # RFC 8410 PKCS#8 Ed25519 key with the same deterministic seed as write-fixtures.py.
    key = scratch / "fixture.pk8"
    key.touch(mode=0o600)
    key.write_bytes(bytes.fromhex("302e020100300506032b657004220420") + bytes(range(32)))
    spki = subprocess.check_output(
        ["openssl", "pkey", "-inform", "DER", "-in", key, "-pubout", "-outform", "DER"],
    )
    assert len(spki) == 44 and spki.startswith(bytes.fromhex("302a300506032b6570032100"))
    public = spki[12:].hex()
    app = scratch / "app"
    app.mkdir()
    app.joinpath("hirsel.hdata").write_text(
        'pkg_v1.Package(name: "local/depot_probe", version: "1.0.0", min_hirsel: "0.6.0", '
        'charge: ChargeV1, sources: [("main.hirsel", "main")], dependencies: '
        '[("std", Toolchain(package: "std", major: 1, authority: []))])\n'
    )
    app.joinpath("main.hirsel").write_text("pub fn main() -> Result[(), Exit] { Ok(()) }\n")
    tls = ssl.create_default_context(cadata=pem)
    direct = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    direct.connect()
    direct.sock = tls.wrap_socket(direct.sock, server_hostname="cache.test")
    direct.request("GET", "/m/p/" + "0" * 64)
    assert direct.getresponse().status == 401
    direct.close()
    trace = []
    with relay(port, pem, trace) as base:
        writer = scratch / "writer"
        remote_config(writer, base, public, key)
        cold, compiled = compile_app(app, writer, publish=True)
        assert compiled > 0, compiled
        assert any(method == "PUT" and path.startswith("/m/p/") and status == 201
                   for method, path, _, status in trace), trace
        assert any(method == "PUT" and path.startswith("/m/c/") and status == 201
                   for method, path, _, status in trace), trace

        trace.clear()
        reader = scratch / "reader"
        remote_config(reader, base, public)
        warm, rebuilt = compile_app(app, reader)
        assert rebuilt == 0 and warm == cold, (rebuilt, warm == cold)
        assert any(method == "GET" and path.startswith("/m/c/") and status == 200
                   for method, path, _, status in trace), trace
        ranged = [request for request in trace if request[0] == "GET" and request[1].startswith("/m/p/")]
        assert len(ranged) >= 2 and all(kind and status == 206 for _, _, kind, status in ranged), trace
        trace.clear()
        excluded = scratch / "excluded"
        remote_config(excluded, base, None)
        _, rebuilt = compile_app(app, excluded)
        assert rebuilt > 0 and not trace, (rebuilt, trace)

    roots = scratch / "roots.pem"
    roots.write_text(pem)
    direct_reader = scratch / "direct-reader"
    remote_config(direct_reader, f"https://localhost:{port}", public)
    direct_bytes, rebuilt = compile_app(app, direct_reader, roots=roots)
    assert rebuilt == 0 and direct_bytes == cold, (rebuilt, direct_bytes == cold)
    # Test recipe assembly in fresh stores and independent source directories.
    url = f"https://localhost:{port}"
    for command, status in (("build", 7), ("release", 8)):
        app.joinpath("main.hirsel").write_text(
            f"pub fn main() -> Result[(), Exit] {{ Error(Exit(status: {status})) }}\n"
        )
        builder = scratch / f"{command}-writer"
        remote_config(builder, url, public, key)
        built, compiled = compile_app(app, builder, command=command, publish=True, roots=roots)
        assert compiled > 0, (command, compiled)
        consumer = scratch / f"{command}-reader"
        remote_config(consumer, url, public)
        other = consumer / "checkout"
        shutil.copytree(app, other, ignore=shutil.ignore_patterns(".hirsel*"))
        reused, rebuilt = compile_app(other, consumer, command=command, roots=roots)
        assert rebuilt == 0 and built == reused, (command, rebuilt, built == reused)
    print("Cold upload, ranged reads, and direct HTTPS reuse for run, build and release passed. "
          "All trusted readers compiled 0 and linked identical bytes. "
          "The untrusted reader rebuilt locally.")


def main():
    with tempfile.TemporaryDirectory(prefix="cache-client-", dir=os.environ.get("HIRSEL_BOAT_DISK_TMPDIR")) as path:
        scratch = Path(path)
        server = launch(scratch)
        try:
            port, roots = server.stdout.readline().split()
            pem = base64.urlsafe_b64decode(roots + "=" * (-len(roots) % 4)).decode()
            prove(scratch, int(port), pem)
        finally:
            server.stdin.close()
            try:
                server.wait(timeout=10)
            except subprocess.TimeoutExpired:
                server.terminate()
                server.wait(timeout=10)
        assert server.returncode == 0, server.returncode


if __name__ == "__main__":
    main()
