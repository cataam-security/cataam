#!/usr/bin/env python3
"""
SSL/TLS Audit Tool — checks TLS versions, cipher suites, and certificate validity.
Maps findings to PCI DSS 4.0 requirement 4.2 and SOC 2 CC6.7.
Exports Cataam-importable JSON.

Usage:
    python ssl-tls-audit.py --host api.example.com --pci --output tls-findings.json
"""

import argparse
import json
import os
import socket
import ssl
import struct
import sys
import warnings
from datetime import datetime, timezone

try:
    from rich.console import Console
    HAS_RICH = True
    console = Console()
except ImportError:
    HAS_RICH = False
    console = None

TOOL_VERSION = "1.1.0"
CATAAM_IMPORT_VERSION = "1.0"

# PCI DSS 4.0 Req 4.2.1 — deprecated protocols
DEPRECATED_PROTOCOLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}
APPROVED_PROTOCOLS   = {"TLSv1.2", "TLSv1.3"}

# OpenSSL constants that the ssl module does not name in Python 3.8
X509_V_ERR_CERT_HAS_EXPIRED = 10
X509_V_FLAG_PARTIAL_CHAIN = 0x80000

# Status of a required check that could not be run, and of an overall result that depends on one
INCONCLUSIVE = "INCONCLUSIVE"

# Weak cipher substrings — flag if found in negotiated cipher
WEAK_CIPHER_PATTERNS = [
    "NULL", "EXPORT", "DES", "RC4", "RC2", "MD5", "ANON", "ADH", "AECDH",
    "3DES", "IDEA", "SEED", "CAMELLIA128",
]

# Strong forward-secrecy cipher patterns
STRONG_PATTERNS = ["ECDHE", "DHE", "CHACHA20", "AES256", "AES128-GCM"]


def cprint(msg, style=""):
    if console:
        console.print(f"[{style}]{msg}[/{style}]" if style else msg)
    else:
        print(msg)


def probe_sslv3(host: str, port: int, timeout: int):
    """True if the server accepts SSLv3, False if not, None if it gave no answer.

    Python builds no longer support SSLv3, so this sends the first handshake message (ClientHello) by hand and
    only looks at the version in the reply.
    """
    suites = bytes.fromhex("c014c0130039003300160035002f000a0005000400ff")
    hello = b"\x03\x00" + os.urandom(32) + b"\x00" + struct.pack(">H", len(suites)) + suites + b"\x01\x00"
    message = b"\x01" + struct.pack(">I", len(hello))[1:] + hello
    reply = b""
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.sendall(b"\x16\x03\x00" + struct.pack(">H", len(message)) + message)
            while len(reply) < 11:
                data = sock.recv(11 - len(reply))
                if not data:
                    break
                reply += data
                if reply[0] != 0x16:        # an alert, or not TLS at all
                    return False
    except ConnectionResetError:
        return False
    except OSError:
        return None
    # handshake record (0x16) that holds a ServerHello (2) with version 3.0
    return len(reply) == 11 and reply[0] == 0x16 and reply[5] == 2 and reply[9:11] == b"\x03\x00"


def _is_rejection(error: ssl.SSLError) -> bool:
    """True when the server refused the handshake, False when it failed for another reason, such as our own OpenSSL."""
    reason = error.reason or ""
    return (isinstance(error, (ssl.SSLEOFError, ssl.SSLZeroReturnError)) or "ALERT" in reason
            or reason in ("UNSUPPORTED_PROTOCOL", "WRONG_VERSION_NUMBER", "WRONG_SSL_VERSION", "UNEXPECTED_EOF_WHILE_READING"))


def probe_protocol(host: str, port: int, protocol_label: str, timeout: int) -> dict:
    """Attempt a TLS handshake and return connection details.

    "supported" is None when the check could not be run, so that nothing is known about the server.
    """
    result = {"supported": None, "protocol": protocol_label, "cipher": "", "bits": 0, "note": ""}
    if protocol_label == "SSLv3":
        result.update(supported=probe_sslv3(host, port, timeout), note="no answer from the server")
        return result

    version, available = {
        "TLSv1.3": (ssl.TLSVersion.TLSv1_3, ssl.HAS_TLSv1_3),
        "TLSv1.2": (ssl.TLSVersion.TLSv1_2, ssl.HAS_TLSv1_2),
        "TLSv1.1": (ssl.TLSVersion.TLSv1_1, ssl.HAS_TLSv1_1),
        "TLSv1":   (ssl.TLSVersion.TLSv1,   ssl.HAS_TLSv1),
    }[protocol_label]
    if not available:
        result["note"] = f"this Python/OpenSSL build cannot offer {protocol_label}"
        return result

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    if protocol_label in DEPRECATED_PROTOCOLS:
        # At its default security level OpenSSL 3 refuses to offer TLS 1.0 and 1.1 itself, which looks
        # the same as a server that rejects them.
        try:
            ctx.set_ciphers("ALL:@SECLEVEL=0")
        except ssl.SSLError:            # LibreSSL has no security levels
            ctx.set_ciphers("ALL")
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        ctx.minimum_version = version
        ctx.maximum_version = version

    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cipher = ssock.cipher() or ("", "", 0)
                result.update(supported=True, cipher=cipher[0], bits=cipher[2])
    except ssl.SSLError as e:
        if _is_rejection(e):
            result["supported"] = False
        else:
            result["note"] = e.reason or str(e)
    except ConnectionResetError:
        result["supported"] = False
    except OSError as e:
        result["note"] = str(e)
    return result


def _cert_time(value: str):
    return datetime.strptime(value, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc) if value else None


def _fetch_certificate(host: str, port: int, timeout: int, ctx: ssl.SSLContext) -> tuple:
    """The server certificate as (details, DER bytes). Python leaves the details empty when ctx does not verify."""
    ctx.check_hostname = False
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            return ssock.getpeercert(), ssock.getpeercert(binary_form=True)


def get_certificate_info(host: str, port: int, timeout: int) -> dict:
    """Certificate details, with "expired" or "untrusted" set when verification fails."""
    untrusted = ""
    try:
        ctx = ssl.create_default_context()
        ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT     # on by default from Python 3.13; keep results the same everywhere
        try:
            cert, _ = _fetch_certificate(host, port, timeout, ctx)
        except ssl.SSLCertVerificationError as e:
            if e.verify_code == X509_V_ERR_CERT_HAS_EXPIRED:
                return {"expired": True}
            untrusted = e.verify_message
            # Python only reports the dates of a certificate that it verified. Trust exactly this one, so
            # that an expired certificate is recognised even when its issuer is unknown.
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            _, der = _fetch_certificate(host, port, timeout, ctx)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.load_verify_locations(cadata=der)
            ctx.verify_flags |= X509_V_FLAG_PARTIAL_CHAIN
            cert, _ = _fetch_certificate(host, port, timeout, ctx)
        if not cert:
            return {"error": "No certificate presented", "untrusted": untrusted}

        not_after, not_before = _cert_time(cert.get("notAfter", "")), _cert_time(cert.get("notBefore", ""))
        subject = dict(x[0] for x in cert.get("subject", []))
        issuer  = dict(x[0] for x in cert.get("issuer",  []))
        return {
            "untrusted":      untrusted,
            "subject_cn":     subject.get("commonName", ""),
            "issuer_cn":      issuer.get("commonName", ""),
            "not_before":     not_before.isoformat() if not_before else "",
            "not_after":      not_after.isoformat()  if not_after  else "",
            "days_remaining": (not_after - datetime.now(timezone.utc)).days if not_after else None,
            "san":            [v for _, v in cert.get("subjectAltName", [])],
            "version":        cert.get("version", 0),
            "serial":         str(cert.get("serialNumber", "")),
        }
    except ssl.SSLCertVerificationError as e:
        if e.verify_code == X509_V_ERR_CERT_HAS_EXPIRED:
            return {"expired": True}
        return {"error": e.verify_message, "untrusted": untrusted}
    except Exception as e:
        return {"error": str(e), "untrusted": untrusted}


def audit(host: str, port: int, timeout: int, pci_mode: bool) -> list:
    findings = []

    def finding(control, title, status, detail="", severity="MEDIUM", framework="PCI DSS 4.0"):
        findings.append({
            "control":   control,
            "title":     title,
            "status":    status,
            "severity":  severity,
            "detail":    detail,
            "framework": framework,
            "pci_req":   "4.2.1",
            "iso27001":  "A.8.24",
            "soc2":      "CC6.7",
            "cataam_tags": [f"severity:{severity.lower()}", "source:tls-audit", f"host:{host}"],
        })
        color_map = {"PASS": "green", "FAIL": "red", "WARN": "yellow", INCONCLUSIVE: "magenta"}
        color = color_map.get(status, "white")
        cprint(f"[{color}][{status}][/{color}] [{control}] {title}")
        if detail:
            cprint(f"       {detail}", "dim")

    # Protocol checks
    cprint("\n--- Protocol Support ---")
    approved, unknown = [], []
    for proto in ["TLSv1.3", "TLSv1.2", "TLSv1.1", "TLSv1", "SSLv3"]:
        result = probe_protocol(host, port, proto, timeout)
        if proto in DEPRECATED_PROTOCOLS:
            if result["supported"]:
                finding(f"TLS.{proto}", f"Deprecated protocol {proto} is disabled",
                        "FAIL", f"{proto} is accepted — PCI DSS 4.0 prohibits this", "HIGH")
            elif result["supported"] is None:
                finding(f"TLS.{proto}", f"Deprecated protocol {proto} is disabled",
                        INCONCLUSIVE, f"Not tested: {result['note']}")
            else:
                finding(f"TLS.{proto}", f"Deprecated protocol {proto} is disabled",
                        "PASS", f"{proto} rejected (good)")
        else:
            if result["supported"]:
                approved.append(proto)
                cipher = result.get("cipher", "")
                bits   = result.get("bits", 0)
                weak = any(p in cipher.upper() for p in WEAK_CIPHER_PATTERNS)
                finding(f"TLS.{proto}", f"{proto} supported with strong cipher",
                        "PASS" if not weak else "WARN",
                        f"Cipher: {cipher} ({bits} bits)" + (" — weak cipher!" if weak else ""),
                        "MEDIUM" if weak else "LOW")
            elif result["supported"] is None:
                unknown.append(f"{proto}: {result['note']}")

    if not approved and unknown:
        finding("TLS.MIN", "TLS 1.2 or TLS 1.3 is supported", INCONCLUSIVE, f"Not tested: {'; '.join(unknown)}")
    elif not approved:
        finding("TLS.MIN", "TLS 1.2 or TLS 1.3 is supported", "FAIL",
                "The server accepted neither TLSv1.2 nor TLSv1.3", "HIGH")

    # Certificate checks
    cprint("\n--- Certificate ---")
    cert = get_certificate_info(host, port, timeout)
    if cert.get("untrusted"):
        # Internal services often use a private CA, so this only fails an audit against PCI DSS
        finding("CERT.3", "Certificate is trusted", "FAIL" if pci_mode else "WARN",
                f"Certificate is not trusted: {cert['untrusted']}", "HIGH" if pci_mode else "MEDIUM")
    if cert.get("expired"):
        finding("CERT.1", "Certificate is not expired", "FAIL", "Certificate has expired", "CRITICAL")
    elif "error" in cert:
        finding("CERT.1", "Certificate is valid and accessible", INCONCLUSIVE, f"Not tested: {cert['error']}")
    else:
        days = cert.get("days_remaining", 0)
        if days is None:
            finding("CERT.1", "Certificate expiry", INCONCLUSIVE, "Could not determine expiry date")
        elif days < 0:
            finding("CERT.1", "Certificate is not expired", "FAIL",
                    f"Certificate expired {abs(days)} days ago", "CRITICAL")
        elif days <= 30:
            finding("CERT.1", "Certificate is not expired", "WARN",
                    f"Certificate expires in {days} days — renew soon", "HIGH")
        else:
            finding("CERT.1", "Certificate is not expired", "PASS",
                    f"Valid for {days} more days (expires {cert['not_after'][:10]})")

        if pci_mode and cert.get("version", 0) < 3:
            finding("CERT.2", "Certificate uses X.509 v3", "FAIL",
                    f"Certificate version: {cert.get('version')} (PCI requires v3)", "HIGH")
        else:
            finding("CERT.2", "Certificate uses X.509 v3", "PASS")

    # PCI DSS pass/fail summary
    if pci_mode:
        cprint("\n--- PCI DSS 4.0 Requirement 4.2.1 Assessment ---")
        failed = [f for f in findings if f["status"] == "FAIL"]
        untested = [f["control"] for f in findings if f["status"] == INCONCLUSIVE]
        overall = "PCI DSS 4.0 Req 4.2.1 — Overall Assessment"
        if failed:
            finding("PCI.4.2.1", overall, "FAIL",
                    f"{len(failed)} control(s) failed — remediation required before PCI audit", "HIGH")
        elif untested:
            finding("PCI.4.2.1", overall, INCONCLUSIVE,
                    f"No control failed, but {len(untested)} could not be tested: {', '.join(untested)}", "HIGH")
        else:
            warnings_left = sum(1 for f in findings if f["status"] == "WARN")
            finding("PCI.4.2.1", overall, "PASS",
                    f"No control failed, {warnings_left} need(s) review (WARN)" if warnings_left
                    else "All TLS configuration controls passed", "LOW")

    return findings


def write_cataam_json(findings: list, host: str, port: int, output_path: str):
    total = len(findings)
    payload = {
        "cataam_import_version": CATAAM_IMPORT_VERSION,
        "tool": "ssl-tls-audit",
        "tool_version": TOOL_VERSION,
        "scan_timestamp": datetime.now(timezone.utc).isoformat(),
        "target": {"host": host, "port": port},
        "frameworks": ["PCI DSS 4.0", "ISO 27001:2022 A.8.24", "SOC 2 CC6.7"],
        "summary": {
            "total": total,
            "pass":  sum(1 for f in findings if f["status"] == "PASS"),
            "fail":  sum(1 for f in findings if f["status"] == "FAIL"),
            "warn":  sum(1 for f in findings if f["status"] == "WARN"),
            "inconclusive": sum(1 for f in findings if f["status"] == INCONCLUSIVE),
        },
        "findings": findings,
    }
    with open(output_path, "w") as fh:
        json.dump(payload, fh, indent=2)
    cprint(f"\nCataam JSON written to {output_path}", "green")
    cprint("Import at: https://cataam.com/import", "dim")


def main():
    parser = argparse.ArgumentParser(description="Cataam SSL/TLS Audit (PCI DSS 4.0 Req 4.2)")
    parser.add_argument("--host",    required=True,  help="Hostname or IP to audit")
    parser.add_argument("--port",    type=int, default=443, help="Port (default: 443)")
    parser.add_argument("--pci",     action="store_true",   help="Apply PCI DSS 4.0 pass/fail thresholds")
    parser.add_argument("--output",  default="",            help="Cataam-importable JSON output file")
    parser.add_argument("--timeout", type=int, default=10,  help="Connection timeout seconds (default: 10)")
    args = parser.parse_args()

    cprint("=" * 56, "bold")
    cprint(f" Cataam TLS Audit v{TOOL_VERSION}", "bold")
    cprint(f" Target: {args.host}:{args.port} | PCI mode: {args.pci}", "dim")
    cprint("=" * 56, "bold")

    try:
        socket.create_connection((args.host, args.port), timeout=args.timeout).close()
    except OSError as e:
        print(f"ERROR: could not connect to {args.host}:{args.port}, nothing was checked: {e}", file=sys.stderr)
        sys.exit(2)

    findings = audit(args.host, args.port, args.timeout, args.pci)

    total = len(findings)
    passed = sum(1 for f in findings if f["status"] == "PASS")
    failed = sum(1 for f in findings if f["status"] == "FAIL")
    untested = sum(1 for f in findings if f["status"] == INCONCLUSIVE)
    cprint(f"\nSummary: {passed}/{total} passed | {failed} failed | {untested} inconclusive", "bold")

    if args.output:
        write_cataam_json(findings, args.host, args.port, args.output)


if __name__ == "__main__":
    main()
