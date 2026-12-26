"""Tests for ssl-tls-audit.py. Run: python3 tools/tests/test_ssl_tls_audit.py

They run the tool against local servers: `openssl s_server` with certificates made on the spot, and small
stubs for behaviour that openssl cannot show. Nothing leaves the machine.
"""
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import contextmanager
from pathlib import Path

TOOL = Path(__file__).resolve().parents[1] / "ssl-tls-audit.py"
LEGACY = ["-cipher", "ALL:@SECLEVEL=0"]
CA_CONFIG = """
[ca]
default_ca = test
[test]
dir = {dir}
new_certs_dir = {dir}
database = {dir}/index.txt
serial = {dir}/serial
default_md = sha256
policy = any
x509_extensions = v3
[any]
commonName = supplied
[v3]
subjectAltName = DNS:localhost
"""


def _openssl(*args):
    subprocess.run(["openssl", *args], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def _make_certificate(folder, name, start, end):
    """A self-signed certificate for localhost with the given dates; key and certificate in one file."""
    work = Path(folder) / name
    work.mkdir()
    (work / "index.txt").touch()
    (work / "serial").write_text("01\n")
    (work / "ca.cnf").write_text(CA_CONFIG.format(dir=work))
    key, request, cert = (str(work / f) for f in ("key.pem", "request.pem", "cert.pem"))
    _openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", request, "-subj", "/CN=localhost")
    _openssl("ca", "-batch", "-selfsign", "-config", str(work / "ca.cnf"), "-keyfile", key, "-in", request,
             "-out", cert, "-startdate", start, "-enddate", end, "-notext")
    both = work / "both.pem"
    both.write_text(Path(key).read_text() + Path(cert).read_text())
    return str(both)


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@contextmanager
def _tls_server(cert, *options):
    port = _free_port()
    server = subprocess.Popen(["openssl", "s_server", "-accept", str(port), "-cert", cert, "-quiet", *options],
                              stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", port), timeout=1).close()
                break
            except OSError:
                time.sleep(0.05)
        yield port
    finally:
        server.terminate()
        server.wait()


@contextmanager
def _stub_server(reply):
    """Answers the first bytes of every connection with reply; None means that it stays silent."""
    listener = socket.create_server(("127.0.0.1", 0))
    open_connections = []

    def serve():
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            open_connections.append(conn)
            if reply is not None:
                conn.recv(4096)
                conn.sendall(reply)

    threading.Thread(target=serve, daemon=True).start()
    try:
        yield listener.getsockname()[1]
    finally:
        listener.close()
        for conn in open_connections:
            conn.close()


def _audit(port, *options, trust=os.devnull, code=None):
    """(finding status by control, JSON report, process) for one run. trust is the file of trusted certificates."""
    with tempfile.TemporaryDirectory() as folder:
        output = Path(folder) / "report.json"
        run = [sys.executable, "-c", code] if code else [sys.executable, str(TOOL)]
        env = {**os.environ, "SSL_CERT_FILE": trust, "SSL_CERT_DIR": folder, "PYTHONIOENCODING": "utf-8"}
        res = subprocess.run([*run, "--host", "localhost", "--port", str(port), "--timeout", "2", "--output", str(output),
                              *options], check=False, env=env, capture_output=True, text=True, encoding="utf-8")
        report = json.loads(output.read_text()) if output.exists() else None
    return {f["control"]: f["status"] for f in report["findings"]} if report else {}, report, res


def test_healthy_server_passes(certs):
    with _tls_server(certs["valid"]) as port:
        found, report, _ = _audit(port, "--pci", trust=certs["valid"])
    assert set(found.values()) == {"PASS"}, found
    assert report["summary"]["pass"] == report["summary"]["total"] == len(found)


def test_deprecated_tls_versions_are_found(certs):
    for option, control in (("-tls1", "TLS.TLSv1"), ("-tls1_1", "TLS.TLSv1.1")):
        with _tls_server(certs["valid"], option, *LEGACY) as port:
            found, _, _ = _audit(port, "--pci", trust=certs["valid"])
        assert found[control] == found["TLS.MIN"] == found["PCI.4.2.1"] == "FAIL", found


def test_expired_certificate_fails_with_and_without_pci(certs):
    with _tls_server(certs["expired"]) as port:
        for trust in (certs["expired"], os.devnull):       # also when its issuer is unknown
            assert _audit(port, trust=trust)[0]["CERT.1"] == "FAIL"
            found, _, _ = _audit(port, "--pci", trust=trust)
            assert found["CERT.1"] == found["PCI.4.2.1"] == "FAIL", found


def test_untrusted_certificate_only_fails_with_pci(certs):
    with _tls_server(certs["valid"]) as port:
        found, _, _ = _audit(port)
        assert found["CERT.3"] == "WARN" and found["CERT.1"] == "PASS", found
        found, _, _ = _audit(port, "--pci")
        assert found["CERT.3"] == found["PCI.4.2.1"] == "FAIL", found


def test_unreachable_port_is_an_error_without_results(certs):
    for options in ((), ("--pci",)):
        _, report, res = _audit(_free_port(), *options)
        assert res.returncode == 2 and report is None
        assert "could not connect" in res.stderr
        assert "PASS" not in res.stdout and "TLSv1" not in res.stdout, res.stdout


def test_a_check_that_could_not_run_is_never_a_pass(certs):
    # a healthy server, with one check made impossible, as on a Python build without TLS 1.0
    code = (f"import runpy, ssl, sys; ssl.HAS_TLSv1 = False; sys.argv = [{str(TOOL)!r}, *sys.argv[1:]]; "
            f"runpy.run_path({str(TOOL)!r}, run_name='__main__')")
    with _tls_server(certs["valid"]) as port:
        found, report, res = _audit(port, "--pci", trust=certs["valid"], code=code)
    assert found["TLS.TLSv1"] == found["PCI.4.2.1"] == "INCONCLUSIVE", found
    assert "FAIL" not in found.values()
    assert report["summary"]["inconclusive"] == 2 and "2 inconclusive" in res.stdout


def test_silent_server_is_inconclusive(certs):
    with _stub_server(None) as port:
        found, _, _ = _audit(port, "--pci")
    assert set(found.values()) == {"INCONCLUSIVE"}, found


def test_sslv3_is_found(certs):
    server_hello = bytes.fromhex("0200002603 00".replace(" ", "")) + bytes(32) + bytes.fromhex("00002f00")
    record = b"\x16\x03\x00" + len(server_hello).to_bytes(2, "big") + server_hello
    with _stub_server(record) as port:
        found, _, _ = _audit(port, "--pci")
    assert found["TLS.SSLv3"] == found["PCI.4.2.1"] == "FAIL", found
    with _stub_server(b"\x15\x03\x00\x00\x02\x02\x28") as port:        # alert: handshake failure
        assert _audit(port)[0]["TLS.SSLv3"] == "PASS"


if __name__ == "__main__":
    if not shutil.which("openssl"):
        sys.exit("These tests need the openssl command.")
    with tempfile.TemporaryDirectory() as tmp:
        year = time.gmtime().tm_year % 100
        certificates = {
            "valid": _make_certificate(tmp, "valid", f"{year - 1:02d}0101000000Z", f"{year + 2:02d}0101000000Z"),
            "expired": _make_certificate(tmp, "expired", f"{year - 3:02d}0101000000Z", f"{year - 1:02d}0101000000Z"),
        }
        for name, fn in list(globals().items()):
            if name.startswith("test_"):
                fn(certificates)
                print(f"ok  {name}")
    print("ALL PASS")
