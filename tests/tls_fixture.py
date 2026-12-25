#!/usr/bin/env python3
"""Ephemeral localhost HTTPS fixture verifying NetTls CA priority and NetClock OpenSSL time override."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import pathlib
import ssl
import subprocess
import sys
import tempfile
import threading


def run(cmd, cwd):
    subprocess.run(cmd, cwd=cwd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)


def make_certs(root: pathlib.Path):
    # CA configuration for openssl ca with explicit startdate/enddate.
    (root / "index.txt").write_text("")
    (root / "serial").write_text("1000\n")
    (root / "newcerts").mkdir()
    ca_cnf = root / "ca.cnf"
    ca_cnf.write_text(
        "[ca]\n"
        "default_ca = CA_default\n"
        "[CA_default]\n"
        f"dir = {root}\n"
        "database = $dir/index.txt\n"
        "new_certs_dir = $dir/newcerts\n"
        "serial = $dir/serial\n"
        "unique_subject = no\n"
        "default_md = sha256\n"
        "policy = policy_any\n"
        "x509_extensions = v3_server\n"
        "copy_extensions = copy\n"
        "[policy_any]\n"
        "commonName = supplied\n"
        "[req]\n"
        "distinguished_name = dn\n"
        "prompt = no\n"
        "[dn]\n"
        "CN = Machess Test CA\n"
        "[v3_ca]\n"
        "basicConstraints = critical, CA:TRUE\n"
        "keyUsage = critical, keyCertSign, cRLSign\n"
        "subjectKeyIdentifier = hash\n"
        "[v3_server]\n"
        "basicConstraints = critical, CA:FALSE\n"
        "keyUsage = critical, digitalSignature, keyEncipherment\n"
        "extendedKeyUsage = serverAuth\n"
        "subjectAltName = IP:127.0.0.1\n"
    )

    # 1. Good test CA valid 2025..2035.
    run(["openssl", "genrsa", "-out", "ca.key", "2048"], root)
    run(["openssl", "req", "-new", "-key", "ca.key", "-subj", "/CN=Machess Good Test CA", "-out", "ca.csr"], root)
    run(
        [
            "openssl", "ca", "-batch", "-selfsign", "-config", str(ca_cnf),
            "-keyfile", "ca.key", "-in", "ca.csr", "-out", "ca.crt",
            "-extensions", "v3_ca", "-startdate", "20250101000000Z", "-enddate", "20350101000000Z",
        ],
        root,
    )

    # 2. Expired "system" CA valid only 2009..2010 (simulates stale Fremantle/DST root).
    run(["openssl", "genrsa", "-out", "exp.key", "2048"], root)
    run(["openssl", "req", "-new", "-key", "exp.key", "-subj", "/CN=Stale 2009 System CA", "-out", "exp.csr"], root)
    run(
        [
            "openssl", "ca", "-batch", "-selfsign", "-config", str(ca_cnf),
            "-keyfile", "exp.key", "-in", "exp.csr", "-out", "expired_sys_ca.crt",
            "-extensions", "v3_ca", "-startdate", "20090101000000Z", "-enddate", "20100101000000Z",
        ],
        root,
    )

    # 3. Server cert valid 2026..2027.
    run(["openssl", "genrsa", "-out", "srv2026.key", "2048"], root)
    run(["openssl", "req", "-new", "-key", "srv2026.key", "-subj", "/CN=127.0.0.1", "-out", "srv2026.csr"], root)
    run(
        [
            "openssl", "ca", "-batch", "-config", str(ca_cnf),
            "-cert", "ca.crt", "-keyfile", "ca.key",
            "-in", "srv2026.csr", "-out", "srv2026.crt",
            "-startdate", "20260101000000Z", "-enddate", "20271231235959Z",
        ],
        root,
    )

    # 4. Future server cert valid ONLY 2031..2033 (proves OpenSSL verifies against NetClock, not OS clock).
    run(["openssl", "genrsa", "-out", "srv2032.key", "2048"], root)
    run(["openssl", "req", "-new", "-key", "srv2032.key", "-subj", "/CN=127.0.0.1", "-out", "srv2032.csr"], root)
    run(
        [
            "openssl", "ca", "-batch", "-config", str(ca_cnf),
            "-cert", "ca.crt", "-keyfile", "ca.key",
            "-in", "srv2032.csr", "-out", "srv2032.crt",
            "-startdate", "20310101000000Z", "-enddate", "20331231235959Z",
        ],
        root,
    )


def start_https(cert: pathlib.Path, key: pathlib.Path, body: bytes):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    class QuietServer(ThreadingHTTPServer):
        def handle_error(self, request, client_address):
            pass

    srv = QuietServer(("127.0.0.1", 0), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=str(cert), keyfile=str(key))
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def main():
    if len(sys.argv) != 2:
        sys.stderr.write("Usage: tls_fixture.py <net-tls-test>\n")
        return 2
    with tempfile.TemporaryDirectory(prefix="machess-tls-fixture-") as tmp:
        root = pathlib.Path(tmp)
        make_certs(root)
        s2026 = start_https(root / "srv2026.crt", root / "srv2026.key", b"ok-2026")
        s2032 = start_https(root / "srv2032.crt", root / "srv2032.key", b"ok-2032")
        try:
            url2026 = f"https://127.0.0.1:{s2026.server_port}/"
            url2032 = f"https://127.0.0.1:{s2032.server_port}/"
            return subprocess.call([
                sys.argv[1],
                url2026,
                url2032,
                str(root / "ca.crt"),
                str(root / "expired_sys_ca.crt"),
            ])
        finally:
            s2026.shutdown()
            s2026.server_close()
            s2032.shutdown()
            s2032.server_close()


if __name__ == "__main__":
    raise SystemExit(main())
