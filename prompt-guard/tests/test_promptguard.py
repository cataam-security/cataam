"""Tests for the Prompt Guard core. Run: python -m pytest -q  (or python tests/test_promptguard.py)."""
import base64
import json
import random
import string
import sys
import time
from pathlib import Path
from zlib import crc32

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(1, str(Path(__file__).resolve().parents[1] / "challenge"))

from promptguard.detectors import _BASE62, _IBAN_LENGTHS, _RULES_PATH, Detector, _github_ok, _luhn_ok, _verhoeff_ok
from promptguard.engine import Engine
from validators import github_token_make

SAMPLE = (
    "Here's my code, why does deploy fail?\n"
    "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n"
    "aws_key = AKIAIOSFODNN7EXAMPLE\n"
    "openai_key = sk-proj-abcdefghij1234567890ABCDEFqrstuvwx\n"
    "contact me at jane.doe@acme.com or 415-555-0132\n"
    "card 4111 1111 1111 1111 on file\n"
)


def test_detects_core_categories():
    f = Detector().scan(SAMPLE)
    labels = {x.label for x in f}
    assert "AWS Access Key ID" in labels
    assert "AWS Secret Access Key" in labels
    assert "OpenAI API Key" in labels
    assert "Email Address" in labels
    assert "Credit Card Number" in labels   # Luhn-valid test card
    assert Detector.max_severity(f) == "CRITICAL"


def test_anthropic_key_is_not_labelled_openai():
    f = Detector().scan("export KEY=sk-ant-api03-" + "abcDEF123_" * 8)
    assert [x.rule_id for x in f] == ["anthropic-api-key"]


def test_keys_ending_in_a_dash_are_matched_whole():
    for key in ("AIza" + "b2" * 17 + "-", "SG." + "a1" * 11 + "." + "b2" * 21 + "-", "sk-ant-" + "a1" * 12 + "-",
                "sk-proj-" + "a1" * 12 + "-"):
        assert [x.match for x in Detector().scan(f"use {key} here")] == [key]


def test_reversible_round_trip():
    eng = Engine()
    res = eng.inspect(SAMPLE, destination="chat.openai.com", surface="browser")
    # the redacted prompt must NOT contain the raw secrets
    assert "AKIAIOSFODNN7EXAMPLE" not in res.redacted
    assert "wJalrXUtnFEMI" not in res.redacted
    assert "«PG:" in res.redacted
    # restoring a (simulated) model response re-inserts the originals
    answer = "Your key «PG:AWS_ACCESS_KEY_ID:1» is fine; rotate it anyway."
    restored = eng.restore(answer, res.vault)
    assert "AKIAIOSFODNN7EXAMPLE" in restored


def test_evidence_has_controls_and_no_raw_secret():
    res = Engine().inspect(SAMPLE)
    ev = res.event
    assert ev["cataam_import_version"] == "1.0"
    assert ev["event_type"] == "ai_egress_control"
    # the moat: mapped, auditor-ready controls present
    assert "iso42001" in ev["controls"]
    assert "eu_ai_act" in ev["controls"]
    assert any("Art.12" in c for c in ev["controls"]["eu_ai_act"])
    # privacy: evidence must never carry the raw secret
    blob = str(ev)
    assert "AKIAIOSFODNN7EXAMPLE" not in blob
    assert "wJalrXUtnFEMI" not in blob


def test_clean_prompt_is_untouched():
    res = Engine().inspect("How do I reverse a linked list in Python?")
    assert res.clean
    assert res.redacted == res.original


PROVIDER_SAMPLES = [
    ("SendGrid API Key", "SG." + "abcdefghijklmnopqrstuv" + "." + "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ"),
    ("Twilio API Key SID", "SK" + "0123456789abcdef" * 2),
    ("Azure Storage Account Key", "AccountKey=" + "A" * 86 + "=="),
    ("Azure SAS Signature", "https://example.blob.core.windows.net/container?sv=2020-08-04&sig=" + "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ%3D"),
    ("Cloudflare API Token", "cloudflare_api_token = " + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789ABCD"),
    ("Cloudflare Global API Key", "cloudflare_api_key = " + "0123456789abcdef0123456789abcdef01234"),
    ("Twilio Auth Token", "twilio_auth_token = " + "0123456789abcdef" * 2),
]


def test_detects_provider_tokens():
    for label, sample in PROVIDER_SAMPLES:
        labels = {x.label for x in Detector().scan(sample)}
        assert label in labels, sample


def test_provider_names_clean_text_no_findings():
    f = Detector().scan("How do I configure SendGrid, Twilio, Azure and Cloudflare in Python?")
    assert f == []


NEW_PROVIDER_SAMPLES = [
    ("huggingface-token", "Hugging Face Token", "hf_" + "aB3dE5fG7hI9jK1lM2nO4pQ6rS8tU0vW2x"),
    ("npm-token", "npm Access Token", "npm_" + "aB3dE5fG7hI9jK1lM2nO4pQ6rS8tU0vW2xY4"),
    ("pypi-token", "PyPI API Token", "pypi-AgEIcHlwaS5vcmc" + "aB3dE5fG7hI9jK1lM2nO4pQ6rS8tU0vW2xY4z6A8b"),
    ("digitalocean-token", "DigitalOcean API Token", "dop_v1_" + "0123456789abcdef" * 4),
    ("mailgun-api-key", "Mailgun API Key", "key-" + "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6"),
]
DATADOG_API_KEY = "0123456789abcdef" * 2
DATADOG_APP_KEY = DATADOG_API_KEY + "01234567"


def test_detects_new_provider_tokens():
    det = Detector()
    for rule_id, label, token in NEW_PROVIDER_SAMPLES:
        text = f"why does {token} fail?"
        assert [(f.rule_id, f.label, f.match) for f in det.scan(text)] == [(rule_id, label, token)], token
        assert token not in Engine().inspect(text).redacted
    for text, rule_id, value in (
        (f"DD_API_KEY={DATADOG_API_KEY}", "datadog-api-key", DATADOG_API_KEY),
        (f'datadog_api_key = "{DATADOG_API_KEY}"', "datadog-api-key", DATADOG_API_KEY),
        (f'{{"DD_API_KEY": "{DATADOG_API_KEY}"}}', "datadog-api-key", DATADOG_API_KEY),
        (f"DD_APP_KEY={DATADOG_APP_KEY}", "datadog-app-key", DATADOG_APP_KEY),
        (f"datadog_app_key: '{DATADOG_APP_KEY}'", "datadog-app-key", DATADOG_APP_KEY),
    ):
        assert [(f.rule_id, f.match) for f in det.scan(text)] == [(rule_id, value)], text
        assert value not in Engine().inspect(text).redacted


def test_new_provider_tokens_near_misses_are_not_flagged():
    det = Detector()
    hf, npm = "aB3dE5fG7hI9jK1lM2nO4pQ6rS8tU0vW2x", "aB3dE5fG7hI9jK1lM2nO4pQ6rS8tU0vW2xY4"
    for rule_id, bad in (
        ("huggingface-token", "hf_" + hf + "Z"), ("huggingface-token", "hf_" + hf[:-1]),
        ("npm-token", "npm_" + npm + "z"), ("npm-token", "npm_" + npm[:-1]),
        ("pypi-token", "pypi-" + "aB3dE5fG7hI9jK1lM2nO4"),
        ("pypi-token", "pypi-" + "abcdefghijklmnopqrstuvwxyzabcdefghijkl"),
        ("datadog-api-key", "DD_API_KEY=" + DATADOG_APP_KEY), ("datadog-api-key", "DD_API_KEY=" + DATADOG_API_KEY + "g"),
        ("datadog-api-key", "api_key=" + DATADOG_API_KEY),
        ("datadog-app-key", "DD_APP_KEY=" + DATADOG_API_KEY), ("datadog-app-key", "datadog_app_key=" + DATADOG_API_KEY + "0"),
        ("digitalocean-token", "dop_v1_" + "0123456789abcdef" * 4 + "0"),
        ("digitalocean-token", "dop_v1_" + "0123456789abcdef" * 3 + "0123456789abcde"),
        ("mailgun-api-key", "key-" + DATADOG_API_KEY + "0"), ("mailgun-api-key", "key-" + DATADOG_API_KEY + "z"),
        ("mailgun-api-key", "key-" + "0123456789abcde" * 2), ("mailgun-api-key", "monkey-" + DATADOG_API_KEY),
    ):
        assert [f for f in det.scan(bad) if f.rule_id == rule_id] == [], (rule_id, bad)


def test_new_provider_placeholders_are_not_flagged():
    det = Detector()
    for text in (
        "hf_" + "x" * 34, "npm_" + "x" * 36, "pypi-" + "x" * 50, "DD_API_KEY=" + "x" * 32,
        "dop_v1_" + "0" * 64, "key-" + "0" * 32, "hf_xxxxxxxx", "npm_<your-token>", "pypi-<your-token>",
        "DD_API_KEY=<your-key>",
    ):
        assert det.scan(text) == [], (text, det.scan(text))


def test_new_provider_names_clean_text_no_findings():
    f = Detector().scan("How do I publish a package to PyPI and npm, and use Hugging Face, Datadog, DigitalOcean and Mailgun?")
    assert f == []


def _make_synthetic_gstin(prefix14: str) -> str:
    alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    factor, total = 1, 0
    for ch in prefix14:
        product = alphabet.index(ch) * factor
        total += product // 36 + product % 36
        factor = 2 if factor == 1 else 1
    return prefix14 + alphabet[(36 - total % 36) % 36]


def test_detects_valid_pan_and_rejects_invalid():
    det = Detector()
    for entity in "PCHFATBLJG":
        pan = f"AAA{entity}Z1234K"
        hits = [f for f in det.scan(f"my pan is {pan}") if f.rule_id == "in-pan"]
        assert len(hits) == 1
        assert hits[0].match == pan
        assert hits[0].category == "pii"
        assert hits[0].severity == "HIGH"

    # Invalid 4th character, wrong length, embedded tokens (leading/trailing), and ordinary uppercase words/codes
    for bad in (
        "AAAZZ1234K",
        "ABCDE1234K",
        "ABCDE1234",
        "AAAPZ123K",
        "XAAAPZ1234K",
        "AAAPZ1234KX",
        "PREAAAPZ1234KPOST",
        "ORDERREF12",
        "HELLO WORLD",
    ):
        hits = [f for f in det.scan(bad) if f.rule_id == "in-pan"]
        assert hits == [], f"Unexpected PAN match for {bad}"


def test_detects_valid_gstin_and_verifies_checksum():
    det = Detector()
    # Independently published example GSTIN (avoids testing the checksum only against itself)
    published_gstin = "27AAPFU0939F1ZV"
    published_hits = det.scan(f"Vendor GSTIN {published_gstin}")
    assert [f.match for f in published_hits if f.rule_id == "in-gstin"] == [published_gstin]
    assert [f for f in published_hits if f.rule_id == "in-pan"] == []
    # A single-character mutation of the check digit must be rejected
    assert [f for f in det.scan("27AAPFU0939F1ZU") if f.rule_id in ("in-gstin", "in-pan")] == []

    valid_gstin = _make_synthetic_gstin("27AAAPZ1234K1Z")
    hits = det.scan(f"GSTIN: {valid_gstin}")
    gstin_hits = [f for f in hits if f.rule_id == "in-gstin"]
    pan_hits = [f for f in hits if f.rule_id == "in-pan"]
    assert len(gstin_hits) == 1
    assert gstin_hits[0].match == valid_gstin
    assert gstin_hits[0].category == "pii"
    assert gstin_hits[0].severity == "MEDIUM"
    assert pan_hits == []

    # Reversible redaction and evidence preview must not expose the raw GSTIN
    res = Engine().inspect(f"Invoice for {valid_gstin}")
    assert valid_gstin not in res.redacted
    assert valid_gstin not in str(res.event)

    # Wrong check character, invalid state code, missing Z, truncated reference
    wrong_char = "0" if valid_gstin[-1] != "0" else "1"
    bad_gstin = valid_gstin[:-1] + wrong_char
    invalid_state = _make_synthetic_gstin("00AAAPZ1234K1Z")
    invalid_state_hi = _make_synthetic_gstin("45AAAPZ1234K1Z")
    no_z = "27AAAPZ1234K1A0"
    truncated = "29ABCDE1234X"
    for bad in (bad_gstin, invalid_state, invalid_state_hi, no_z, truncated, "INVOICE20260001"):
        hits = [f for f in det.scan(bad) if f.rule_id in ("in-gstin", "in-pan")]
        assert hits == [], f"Unexpected GSTIN/PAN match for {bad}: {hits}"


def _aadhaar(rng):
    """A synthetic number that passes Verhoeff, found by trying each check digit."""
    body = rng.choice("23456789") + "".join(rng.choice(string.digits) for _ in range(10))
    return next(body + c for c in string.digits if _verhoeff_ok(body + c))


def test_detects_aadhaar_in_every_layout_and_rejects_bad_checksums():
    rng, det = random.Random(71), Detector()
    assert _verhoeff_ok("2363") and not _verhoeff_ok("2364")   # the worked example for Verhoeff's scheme
    for _ in range(200):
        n = _aadhaar(rng)
        for shown in (n, f"{n[:4]} {n[4:8]} {n[8:]}", f"{n[:4]}-{n[4:8]}-{n[8:]}"):
            assert [f.match for f in det.scan(f"my id is {shown}, please check")] == [shown]
        wrong = n[:-1] + str((int(n[-1]) + rng.randint(1, 9)) % 10)
        assert det.scan(f"my id is {wrong}, please check") == []


def test_order_and_account_numbers_are_not_aadhaar():
    det, n = Detector(), _aadhaar(random.Random(12))
    for text in (f"order {n} shipped", f"tracking number: {n}", f"AWS account id {n} in ap-south-1",
                 f"arn:aws:iam::{n}:role/deploy", f"0{n}", f"{n}7"):
        assert [f for f in det.scan(text) if f.rule_id == "in-aadhaar"] == [], text
    years = [f"{a} {b} {c}" for a in range(2000, 2027) for b in range(2000, 2027) for c in (2019, 2024)]
    for text in years + ["1234 5678 9012 3456 7890"]:
        assert [f for f in det.scan(text) if f.rule_id == "in-aadhaar"] == [], text
    assert det.scan(f"KYC for this order needs {n}")[0].rule_id == "in-aadhaar"


def test_detects_uk_nino_and_rejects_bad_prefixes():
    det = Detector()
    for shown in ("QQ 12 34 56 C", "QQ123456C", "AB 12 34 56 A", "CE123456D", "JX 12 34 56 B"):
        text = f"my nino is {shown}, thanks"
        hits = [f for f in det.scan(text) if f.rule_id == "uk-nino"]
        assert [(f.match, f.category, f.severity) for f in hits] == [(shown, "pii", "HIGH")], shown
        assert shown not in Engine().inspect(text).redacted
    for bad in ("BG123456C", "GB 12 34 56 A", "NK123456A", "KN 12 34 56 A", "TN123456A", "NT123456A",
                "ZZ 12 34 56 A", "QQ123456E", "QQ12345C", "QQ 12 34 56 CC", "XQQ123456C"):
        assert [f for f in det.scan(f"my nino is {bad}, thanks") if f.rule_id == "uk-nino"] == [], bad


def test_detects_emirates_id_with_luhn_check():
    det = Detector()
    body = "784" + "1990" + "1234567"
    eid = next(body + c for c in string.digits if _luhn_ok(body + c))
    for shown in (f"{eid[:3]}-{eid[3:7]}-{eid[7:14]}-{eid[14]}", eid, f"{eid[:3]} {eid[3:7]} {eid[7:14]} {eid[14]}"):
        text = f"my emirates id is {shown}, thanks"
        hits = [f for f in det.scan(text) if f.rule_id == "ae-emirates-id"]
        assert [(f.match, f.category, f.severity) for f in hits] == [(shown, "pii", "HIGH")], shown
        assert shown not in Engine().inspect(text).redacted
    wrong = eid[:-1] + str((int(eid[-1]) + 1) % 10)
    for bad in (f"{wrong[:3]}-{wrong[3:7]}-{wrong[7:14]}-{wrong[14]}", "785-1990-1234567-1", "784-1990-123456-1",
                "784-1990-1234567-12"):
        assert [f for f in det.scan(f"my emirates id is {bad}, thanks") if f.rule_id == "ae-emirates-id"] == [], bad


def test_detects_singapore_nric_fin_with_checksum():
    det = Detector()
    # S0000001I to S0000007H are the first seven NRIC numbers issued in Singapore
    for shown in ("S0000001I", "S0000002G", "S0000003E", "S0000004C", "S0000005A", "S0000006Z", "S0000007H",
                  "S1234567D", "F1234567N", "T1234567J", "G1234567X"):
        text = f"my nric is {shown}, thanks"
        hits = [f for f in det.scan(text) if f.rule_id == "sg-nric"]
        assert [(f.match, f.category, f.severity) for f in hits] == [(shown, "pii", "HIGH")], shown
        assert shown not in Engine().inspect(text).redacted
    for bad in ("S1234567A", "T1234567A", "F1234567A", "G1234567A", "A1234567D", "S123456D", "S12345678D",
                "M1234567A"):
        assert [f for f in det.scan(f"my nric is {bad}, thanks") if f.rule_id == "sg-nric"] == [], bad


def _iban(rng, country):
    body = "".join(rng.choice(string.digits) for _ in range(_IBAN_LENGTHS[country] - 4))
    number = int("".join(str(int(c, 36)) for c in body + country + "00"))
    return f"{country}{98 - number % 97:02d}{body}"


def test_detects_ibans_and_rejects_bad_checksums():
    rng, det = random.Random(73), Detector()
    assert det.scan("pay GB82 WEST 1234 5698 7654 32")[0].rule_id == "iban"   # registry example
    for country in _IBAN_LENGTHS:
        iban = _iban(rng, country)
        spaced = " ".join(iban[i:i + 4] for i in range(0, len(iban), 4))
        for shown in (iban, spaced):
            for text in (f"pay {shown}, thanks", f"pay {shown} NOW please"):
                assert [(f.rule_id, f.match) for f in det.scan(text)] == [("iban", shown)], text
        wrong = f"{iban[:-1]}{(int(iban[-1]) + 1) % 10}"
        assert [f for f in det.scan(f"asset tag {wrong}") if f.rule_id == "iban"] == []
    for text in ("XX82WEST12345698765432", "GB82WEST1234569876543", "AB12 CDEF 3456 GHIJ"):
        assert [f for f in det.scan(text) if f.rule_id == "iban"] == [], text


def _random_token(rng, n):
    return "".join(rng.choice(string.ascii_letters + string.digits + "+/") for _ in range(n))


def test_identifiers_hashes_and_embedded_data_are_not_flagged():
    blob = _random_token(random.Random(78), 88)
    for text in (
        "refactor getUserAuthenticationTokenFromSessionStoreAsync_v2 please",
        "why is AbstractSingletonProxyFactoryBeanImplementation a singleton?",
        "why is /usr/lib/x86_64-linux-gnu/python3 missing, and what is load_pem_x509_certificates?",
        "rename max_concurrent_background_reindex_operations_per_shard",
        f"image data: data:image/png;base64,{blob}",
        f'<script integrity="sha384-{blob[:64]}"></script>',
        f'the response had ETag: "{blob[:43]}="',
        "commit 3f786850e387550fdab836ed7e6dc881de23001b broke the build",
        "trace_id=4bf92f3577b34da6a3ce929d0e0e4736 took 120ms, pod web-deployment-7d9c6b8f5d-x2k4p restarted",
        "request 9b2f1c4e-8a7d-4c3b-9e1f-2a6d5c8b7e90 timed out",
        "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    ):
        assert Detector().scan(text) == [], text


def test_public_certificates_and_keys_are_not_flagged():
    rng = random.Random(79)
    body = "\n".join(_random_token(rng, 64) for _ in range(12))
    for kind in ("CERTIFICATE", "CERTIFICATE REQUEST", "PUBLIC KEY", "RSA PUBLIC KEY"):
        block = f"-----BEGIN {kind}-----\n{body}\n-----END {kind}-----"
        assert Detector().scan(f"is this valid?\n{block}\nthanks") == []
        # a secret after the block is still found
        assert Detector().scan(f"{block}\nuse {_random_token(rng, 48)} to log in")
    assert Detector().scan(f"ssh-ed25519 {_random_token(rng, 68)} me@laptop") == []


def test_random_secrets_are_still_caught_by_entropy():
    rng = random.Random(78)
    det = Detector()
    for _ in range(300):
        token = _random_token(rng, rng.choice([40, 48, 64]))
        assert det.scan(f"use {token} to log in"), token


def test_requires_never_hides_a_match():
    """`requires` and `four_digits` only skip work: without them, every sample gives the same findings."""
    samples = [SAMPLE] + [s for _, s in PROVIDER_SAMPLES] + [s for _, _, s in NEW_PROVIDER_SAMPLES] + [
        f"DD_API_KEY={DATADOG_API_KEY}", f"DD_APP_KEY={DATADOG_APP_KEY}",
        "xoxb-1234567890-abcdef", "rk_test_" + "a1" * 12, "AIza" + "b2" * 17 + "c", "github_pat_" + "a1" * 18,
        "https://hooks.slack.com/services/T0/B0/xyz", "postgres://admin:hunter22@db/app",
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJl", "-----BEGIN EC PRIVATE KEY-----", "sk-ant-" + "a1" * 12,
        "Passwd: correcthorse", "client-secret=abcdefgh", "ASIA" + "A1" * 8, "auth_token: abcdefgh1",
        _make_synthetic_gstin("27AAAPZ1234K1Z"), "AAAPZ1234K", "123-45-6789", "415-555-0132", "4111 1111 1111 1111",
        "2341 2341 2346", "784-1990-1234567-6", "S1234567D",
        "npm_token=a8f5f167f44f4964e6c998", "- name: DB_PASSWORD\n  value: abcdefgh1",
        'variable "db_password" {\n  default = "abcdefgh1"\n}', "login --password abcdefgh1", "Authorization: Basic YWRtaW46aHVudGVyMg==", "my password is abcdefgh1",
        "<password>abcdefgh1</password>", "machine a.b login c password abcdefgh1", "curl -u bob:abcdefgh1 https://a.b",
    ]
    for rule in json.loads(_RULES_PATH.read_text())["rules"]:
        shortcuts = {"requires", "four_digits"} & rule.keys()
        if not shortcuts:
            continue
        gated, ungated = Detector([rule]), Detector([{k: v for k, v in rule.items() if k not in shortcuts}])
        found = 0
        for text in samples:
            for shown in (text, text.upper(), text.lower()):
                expected = [(f.start, f.end) for f in ungated.scan(shown)]
                assert [(f.start, f.end) for f in gated.scan(shown)] == expected, (rule["id"], shown)
                found += len(expected)
        assert found, f"no sample exercises {rule['id']}"


def test_many_findings_scan_in_linear_time():
    text = "\n".join(f"user{i}@example.com" for i in range(40_000))
    start = time.perf_counter()
    findings = Detector().scan(text)
    assert len(findings) == 40_000
    assert time.perf_counter() - start < 5   # about 20 s when every earlier span was re-checked


def _aws_key(rng):
    return "AKIA" + "".join(rng.choice(string.ascii_uppercase + string.digits) for _ in range(16))


def _github_token(rng, prefix="ghp"):
    body = "".join(rng.choice(_BASE62) for _ in range(30))
    number, check = crc32(body.encode()), ""
    while len(check) < 6:
        number, digit = divmod(number, 62)
        check = _BASE62[digit] + check
    return f"{prefix}_{body}{check}"


def _grouped(value, size, sep=" "):
    return sep.join(value[i:i + size] for i in range(0, len(value), size))


def _assert_whole_match(text, shown, rule_id):
    found = [(f.rule_id, f.match, text[f.start:f.end]) for f in Detector().scan(text)]
    assert found == [(rule_id, shown, shown)], (text, found)
    assert shown not in Engine().inspect(text).redacted


def test_keys_typed_in_groups_are_redacted_whole():
    rng = random.Random(69)
    for size in range(1, 11):
        for _ in range(10):
            shown = _grouped(_aws_key(rng), size)
            for text in (f"the key {shown} fails", f'key = "{shown}"', f"I used {shown}, then it broke", shown):
                _assert_whole_match(text, shown, "aws-access-key-id")
        github = _grouped(_github_token(rng), size)
        for text in (f"token: {github}", f"why does {github} keep failing"):
            _assert_whole_match(text, github, "github-token")
    dashed = _grouped(_aws_key(rng), 4, "-")
    _assert_whole_match(f"key {dashed} fails", dashed, "aws-access-key-id")


def test_numbers_that_were_already_spaced_are_found_after_regrouping():
    rng = random.Random(72)
    for _ in range(30):
        aadhaar, iban = _grouped(_aadhaar(rng), 4), _grouped(_iban(rng, "FR"), 4)
        for value, rule_id in ((aadhaar, "in-aadhaar"), (iban, "iban"), ("4111 1111 1111 1111", "credit-card")):
            shown = _grouped(value, 4)
            for text in (f"my id is {shown}, please check", f'token: "{shown}"', f"key = {shown}"):
                assert any(f.rule_id == rule_id and f.match == shown for f in Detector().scan(text)), text
    assert Detector().scan("a  b  12  34\n    return  x - 1\n  - 5  - 6  1234  5678") == []


def test_invisible_characters_do_not_hide_a_key():
    rng = random.Random(70)
    for char in "\u200b\u200c\u200d\u2060\ufeff\u00ad":
        key = _aws_key(rng)
        for shown in (char.join(key), key[:7] + char * 3 + key[7:]):
            _assert_whole_match(f"caf\u00e9 key {shown} fails", shown, "aws-access-key-id")


def test_lowercase_aws_key_is_detected():
    _assert_whole_match("key akiaiosfodnn7example fails", "akiaiosfodnn7example", "aws-access-key-id")
    assert Detector().scan("the asiapacificoverviewx table") == []


def test_aws_key_after_an_underscore_is_detected():
    _assert_whole_match("rename key_AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE", "aws-access-key-id")


def test_prose_in_equal_length_words_is_not_flagged():
    rng = random.Random(71)
    words = "this that with from when what does have been into user data test code file line port null main 2024 8080"
    for _ in range(500):
        text = " ".join(rng.choice(words.split()) for _ in range(30))
        assert [f for f in Detector().scan(text) if "groups" in f.detail] == [], text
    for text in ("use sk-learn pipeline training examples", "\u0928\u092e\u0938\u094d\u200d\u0924\u0947 world",
                 "ship it \U0001f468\u200d\U0001f469\u200d\U0001f467 today", "a-b-c-d-e-f-g and 2026-01-02"):
        assert Detector().scan(text) == [], text


CYRILLIC = dict(zip("aeopcxAEKMOPST", "\u0430\u0435\u043e\u0440\u0441\u0445\u0410\u0415\u041a\u041c\u041e\u0420\u0405\u0422"))


def test_lookalike_letters_do_not_hide_a_secret():
    rng = random.Random(81)
    for secret, rule_id in (
        (_aws_key(rng), "aws-access-key-id"),
        ("github_pat_" + "aEo1" * 9, "github-token"),
        ("sk-ant-api03-" + "aEoPcX12" * 8, "anthropic-api-key"),
        ("jane.cooper@example.com", "email"),
        ("AAAPZ1234K", "in-pan"),
    ):
        cyrillic = "".join(CYRILLIC.get(c, c) for c in secret)
        fullwidth = "".join(chr(ord(c) + 0xFEE0) for c in secret)
        partly = cyrillic[:5] + secret[5:]
        for shown in (cyrillic, fullwidth, partly):
            _assert_whole_match(f"look at {shown} please", shown, rule_id)
    both = "\u200b".join("".join(CYRILLIC.get(c, c) for c in _aws_key(rng)))
    _assert_whole_match(f"look at {both} please", both, "aws-access-key-id")


def test_secrets_after_a_written_line_break_are_redacted():
    rng = random.Random(110)
    for secret, rule_id in (
        (_aws_key(rng), "aws-access-key-id"), (_github_token(rng), "github-token"), ("sk_live_" + "a1B2" * 6, "stripe-secret-key"),
        ("sk-ant-api03-" + "aB3_" * 22, "anthropic-api-key"), ("4111 1111 1111 1111", "credit-card"), ("AAAPZ1234K", "in-pan"),
        ("jane@example.com", "email"), (_aadhaar(rng), "in-aadhaar"),
    ):
        for mark in ("\\n", "\\r\\n", "\\t", "\\\\n"):
            _assert_whole_match(f'{{"log": "started{mark}{secret}{mark}done"}}', secret, rule_id)
    for text in ("C:\\new\\table\\report.txt", 'print("a\\nb\\tc")', '{"log": "started\\nretrying in 5 s\\n\\tat main.py:20"}'):
        assert Detector().scan(text) == [], text
    # a password may contain a backslash: it is not cut short
    assert [f.match for f in Detector().scan('password: "hunt\\ner2222"')] == ["hunt\\ner2222"]


def test_secrets_directly_after_other_scripts_are_detected():
    key, github = _aws_key(random.Random(82)), "github_pat_" + "a1" * 18
    for text in ("\u5bc6\u94a5\u662f{}\u8bf7\u68c0\u67e5", "\u30ad\u30fc{}\u3067\u3059", "\u091f\u094b\u0915\u0928{}\u0939\u0948"):
        _assert_whole_match(text.format(key), key, "aws-access-key-id")
        _assert_whole_match(text.format(github), github, "github-token")
    _assert_whole_match("\u5361\u53f74111 1111 1111 1111\u3002", "4111 1111 1111 1111", "credit-card")


def test_other_languages_are_not_flagged():
    for text in (
        "\u041f\u043e\u0447\u0435\u043c\u0443 \u0441\u0435\u0440\u0432\u0435\u0440 \u043d\u0435 \u043e\u0442\u0432\u0435\u0447\u0430\u0435\u0442 \u043d\u0430 \u0437\u0430\u043f\u0440\u043e\u0441\u044b \u043a\u043b\u0438\u0435\u043d\u0442\u0430?",
        "\u0393\u03b9\u03b1\u03c4\u03af \u03b1\u03c0\u03bf\u03c4\u03c5\u03b3\u03c7\u03ac\u03bd\u03b5\u03b9 \u03b7 \u03b4\u03bf\u03ba\u03b9\u03bc\u03ae;",
        "\u092f\u0939 \u0915\u094b\u0921 \u0915\u094d\u092f\u094b\u0902 \u0928\u0939\u0940\u0902 \u091a\u0932\u0924\u093e?",
        "\u3053\u306e\u30b3\u30fc\u30c9\u306f\u306a\u305c\u52d5\u304b\u306a\u3044\u306e\u3067\u3059\u304b\uff1f",
        "na\u00efve caf\u00e9 r\u00e9sum\u00e9 \u2013 \u00dcberpr\u00fcfung der Gr\u00f6\u00dfe",
    ):
        assert Detector().scan(text) == [], text


def test_secrets_split_over_strings_or_lines_are_redacted_whole():
    rng = random.Random(80)
    for _ in range(40):
        key = _aws_key(rng)
        a, b, c = key[:5], key[5:13], key[13:]
        for text, shown in (
            (f'key = "{a}" + "{b}{c}"', f'{a}" + "{b}{c}'),
            (f'key = ("{a}"\n       "{b}"\n       "{c}")', f'{a}"\n       "{b}"\n       "{c}'),
            (f"key = '{a}' +\n  '{b}' +\n  '{c}'", f"{a}' +\n  '{b}' +\n  '{c}"),
            (f"export KEY={a}\\\n{b}\\\n{c}\nrun", f"{a}\\\n{b}\\\n{c}"),
            (f"my key is\n{a}{b}\n{c}\nand it fails", f"{a}{b}\n{c}"),
            (f"KEY={a}{b}\r\n  {c} fails", f"{a}{b}\r\n  {c}"),
        ):
            _assert_whole_match(text, shown, "aws-access-key-id")
    long_key = "sk-ant-api03-" + "aB3_" * 22
    shown = "\\\n".join(long_key[i:i + 40] for i in range(0, len(long_key), 40))
    _assert_whole_match(f'token: "{shown}"', shown, "anthropic-api-key")   # each piece alone is long enough to match
    wrapped = long_key[:60] + "\n" + long_key[60:]
    _assert_whole_match(f"here:\n{wrapped}\nit fails", wrapped, "anthropic-api-key")
    alone = "sk-ant-api03-" + "aB3_" * 21 + "aB"
    _assert_whole_match(f"{alone}\nmain.py line 20 fails", alone, "anthropic-api-key")
    _assert_whole_match("card 4111 1111\\\n 1111 1111", "4111 1111\\\n 1111 1111", "credit-card")
    _assert_whole_match('card "4111 1111" + " 1111 1111"', '4111 1111" + " 1111 1111', "credit-card")


def test_ordinary_multiline_text_is_not_flagged():
    for text in (
        'msg = "could not open " + path + " for reading: " + str(error)',
        'sql = ("select id, name "\n       "from users "\n       "where id = %s")',
        "docker run \\\n  --name web \\\n  -p 8080:80 \\\n  nginx:1.25",
        "12345678\n90123456\n78901234\n56789012",
        "import asyncio\nimport skimage\nfrom sk-learn\nimport pipeline_training_examples_loader",
    ):
        assert Detector().scan(text) == [], text


def _b64(text):
    return base64.b64encode(text.encode()).decode()


def test_encoded_secrets_are_redacted_whole():
    rng = random.Random(70)
    for _ in range(40):
        for secret, rule_id in ((_aws_key(rng), "aws-access-key-id"), ("sk_live_" + "a1B2" * 6, "stripe-secret-key"),
                                (f"jo{rng.randint(10, 99)}@example.com", "email"), (_aadhaar(rng), "in-aadhaar"), ("AAAPZ1234K", "in-pan")):
            percent = "".join(f"%{ord(c):02X}" if i % 2 else c for i, c in enumerate(secret))
            for shown in (_b64(secret), _b64(_b64(secret)), secret.encode().hex(), percent, _b64(secret).rstrip("=")):
                for text in (f"why does this fail? {shown}", f'key="{shown}"', f"id {shown}, please"):
                    found = Detector().scan(text)
                    assert [f.rule_id for f in found] == [rule_id], (text, found)
                    assert found[0].match.rstrip("=") == shown.rstrip("="), (text, found)


def test_only_the_secret_inside_an_encoded_text_is_redacted():
    text = "log " + _b64("the user wrote to jane@example.com about the refund on Monday") + " end"
    res = Engine().inspect(text)
    assert _b64("the user wrote ")[:20] in res.redacted
    assert _b64("jane@example.com")[4:16] not in res.redacted
    assert Engine.restore(res.redacted, res.vault) == text


def test_encoded_data_without_secrets_is_not_flagged():
    rng = random.Random(7)
    for _ in range(200):
        blob = bytes(rng.randrange(256) for _ in range(60))
        for text in (f"data:image/png;base64,{base64.b64encode(blob).decode()}", f"sha256:{blob[:32].hex()}",
                     f"commit {blob[:20].hex()}", "see " + _b64("nothing secret here, just a note to self"),
                     "https://example.com/search?q=how%20to%20rotate%20a%20key&lang=en", "50% of 100%25 is fine"):
            assert Detector().scan(text) == [], text


def _entities(text):
    return "".join(f"&#{ord(c)};" for c in text)


def _unicode_escapes(text):
    return "".join(f"\\u{ord(c):04x}" for c in text)


ESCAPES = (
    _entities,
    lambda s: "".join(f"&#x{ord(c):X};" for c in s),
    lambda s: "".join(f"&#{ord(c):05d};" for c in s),
    lambda s: _entities(s).replace("&", "&amp;"),        # an escaped page, pasted as source
    _unicode_escapes,
    lambda s: _unicode_escapes(s).replace("\\", "\\\\"),    # JSON inside a JSON string
    lambda s: "".join(f"\\u{{{ord(c):x}}}" for c in s),
)


def test_secrets_written_with_character_escapes_are_redacted_whole():
    rng = random.Random(96)
    for escape in ESCAPES:
        for _ in range(5):
            for secret, rule_id in (
                (_aws_key(rng), "aws-access-key-id"),
                (_github_token(rng), "github-token"),
                ("sk-ant-api03-" + "aB3_" * 22, "anthropic-api-key"),
                (f"jo{rng.randint(10, 99)}@example.com", "email"),
                (_card(rng, "4", 16), "credit-card"),
                (_grouped(_iban(rng, "GB"), 4), "iban"),
            ):
                i = rng.randrange(1, len(secret) - 1)
                some = "".join(escape(c) if rng.random() < 0.5 else c for c in secret[1:-1])
                for shown in (escape(secret), escape(secret[:i]) + secret[i:], secret[:i] + escape(secret[i:]),
                              secret[:i] + escape(secret[i]) + secret[i + 1:], escape(secret[0]) + some + escape(secret[-1])):
                    for text in (f"why does {shown} fail?", f'{{"id": "{shown}"}}', f"<td>{shown}</td>"):
                        _assert_whole_match(text, shown, rule_id)
                        res = Engine().inspect(text)
                        assert Engine.restore(res.redacted, res.vault) == text


def test_escapes_combine_with_other_disguises():
    key = _aws_key(random.Random(97))
    a, b = key[:9], key[9:]
    for shown in (
        f"{a}&#8203;{b}", f"{a}\\u200b{b}",                      # an escaped invisible character
        f"\\u0410{key[1:]}", f"&#1040;{key[1:]}",               # an escaped Cyrillic A
        f'{_unicode_escapes(a)}" + "{_unicode_escapes(b)}',
        _entities(_grouped(key, 4)), _entities(_unicode_escapes(key)),
        _b64(key)[:-1] + "\\u003d",                            # how several JSON libraries write "="
    ):
        _assert_whole_match(f"look at {shown} please", shown, "aws-access-key-id")


def test_escapes_around_a_secret_do_not_hide_it_and_are_kept():
    key = _aws_key(random.Random(98))
    for before, after in (("\\u0022", "\\u0022"), ("\\u003c", "\\u003e"), ("&#34;", "&#34;"), ("caf\\u00e9\\u0020", "&#33;")):
        res = Engine().inspect(f"see {before}{key}{after} here")
        assert [f.match for f in res.findings] == [key], res.findings
        assert res.redacted.startswith(f"see {before}\u00ab") and res.redacted.endswith(f"\u00bb{after} here")


def test_text_about_escapes_is_not_flagged():
    for text in (
        "write &amp; as &amp;amp;, &lt; as &amp;lt; and a space as &nbsp; or &#160;",
        "&#65; is A, &#x41; is A too, and so is \\u0041 in JavaScript or \\u{41} since ES6",
        "&copy; 2026 Caf&#233; Ren&eacute;e &#8212; it&#39;s open &#8230; &#128512;",
        '{"title": "Caf\\u00e9 \\u4f60\\u597d \\ud83d\\ude00", "html": "\\u003cp class=\\u0022intro\\u0022\\u003eHello\\u003c/p\\u003e"}',
        "&#12; &#; &#x; \\u \\u12 \\u{} &#1114112; &#x110000; &#9999999; C:\\users\\update",
        "fix issue &#1234 and https://example.com/?a=1&b=2#section-12",
        "password: &#34;&#34; or \\u003cyour-password-here\\u003e",
        _entities("How do I reverse a linked list in Python?"), _unicode_escapes("commit 3f786850e387550fdab836ed7e6dc881de23001b"),
    ):
        assert Detector().scan(text) == [], (text, Detector().scan(text))


def test_large_pages_full_of_escapes_scan_quickly():
    det, size, key = Detector(), 1_000_000, _entities(_aws_key(random.Random(99)))
    words = "the build failed again after user 42 changed the loader\n"
    for name, piece in (("entities", _entities(words)), ("escapes", _unicode_escapes(words)), ("mixed", "it&#39;s <b>42</b> &amp; "),
                        ("nested", "#38;"), ("ampersands", "&amp;"), ("backslashes", "\\"), ("zeros", "0"), ("openings", "&#")):
        page = "&" + (piece * (size // len(piece)))
        start = time.perf_counter()
        found = det.scan(f"{page} {key}")
        took = time.perf_counter() - start
        assert [f.match for f in found] == [key], (name, found[:3])
        assert took < 2, f"{name}: {took:.1f} s"


def test_arbitrary_input_never_crashes_and_offsets_are_exact():
    rng = random.Random(1)
    pieces = ["=", "==", "%4", "%41", "\\\n", '" + "', "\n", " ", "-", "_", "/", "+", ".", "@", "AKIA", "sk-", "eyJ", "GB82",
              "\u200b", "\u0430", "\uff21", "\u00e9", "\U0001f600", "password", "KEY=", "a1", "Zz9", "0x", "4111", "QUtJQQ", "://",
              "&#", "&#65;", "&#x4b", "&amp;", "\\u0041", "\\u", "\\\\u{49}", "\\ud83d", "&#1114112;", ";"]
    engine = Engine()
    for _ in range(4000):
        text = "".join(rng.choice(pieces) for _ in range(rng.randint(1, 60)))
        res = engine.inspect(text)
        end = 0
        for f in res.findings:
            assert end <= f.start < f.end <= len(text) and f.match == text[f.start:f.end], (text, f)
            end = f.end
        assert Engine.restore(res.redacted, res.vault) == text


def _pem_body(rng, lines, width=64):
    return "\n".join(_random_token(rng, width) for _ in range(lines)) + "\n" + _random_token(rng, 30) + "=="


def test_private_key_variants_are_redacted_whole():
    rng = random.Random(76)
    for kind in ("RSA ", "EC ", "DSA ", "OPENSSH ", "ENCRYPTED ", ""):
        for lines in (0, 6, 24):
            body = _pem_body(rng, lines) if lines else _random_token(rng, 60)
            key = f"-----BEGIN {kind}PRIVATE KEY-----\n{body}\n-----END {kind}PRIVATE KEY-----"
            for shown in (key, key.replace("\n", "\r\n"), key.replace("\n", "\\n"), key.replace("\n", "\n    ")):
                _assert_whole_match(f'my key: "{shown}" and it fails', shown, "private-key-block")
    encrypted = ("-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0A1B2C3D\n\n"
                 f"{_pem_body(rng, 12)}\n-----END RSA PRIVATE KEY-----")
    _assert_whole_match(f"see\n{encrypted}\nthanks", encrypted, "private-key-block")


def test_truncated_and_headerless_private_keys():
    rng = random.Random(77)
    body = "\n".join(_random_token(rng, 64) for _ in range(12))
    truncated = f"-----BEGIN RSA PRIVATE KEY-----\n{body}"
    _assert_whole_match(f"{truncated}\nThe rest was cut off.", truncated, "private-key-block")
    f = Detector().scan(f"what is this?\n{body}\nthanks")
    assert [x.rule_id for x in f] == ["private-key-block"] and f[0].match.strip() == body


def test_public_material_is_not_a_private_key():
    body = _pem_body(random.Random(78), 14)
    for kind in ("CERTIFICATE", "PUBLIC KEY", "CERTIFICATE REQUEST"):
        f = Detector().scan(f"-----BEGIN {kind}-----\n{body}\n-----END {kind}-----")
        assert [x for x in f if x.rule_id == "private-key-block"] == []


def test_github_tokens_are_checked_by_checksum():
    rng = random.Random(77)
    # the challenge kit has its own implementation of the scheme
    assert _github_ok(github_token_make("ghp", "aZ09" * 7 + "bY"))
    for prefix in ("ghp", "gho", "ghu", "ghs", "ghr"):
        for _ in range(20):
            token = _github_token(rng, prefix)
            _assert_whole_match(f"push fails with {token} today", token, "github-token")
            wrong = token[:20] + ("a" if token[20] != "a" else "b") + token[21:]
            assert Detector().scan(f"push fails with {wrong} today") == []
    pat = "github_pat_" + _random_token(rng, 22).replace("+", "a").replace("/", "b") + "_" + "Zz19" * 14 + "abc"
    _assert_whole_match(f"token: {pat}", pat, "github-token")


def test_secrets_in_config_files():
    pw = "vT9!kq#Lm2^x"
    encoded = _b64("vT9kqLm2x-prod")
    for text, secret in (
        (f"DB_PASSWORD={pw}\nDB_PORT=5432", pw),
        (f'export STRIPE_WEBHOOK_SECRET="{pw}"', pw),
        (f"PGPASSWORD={pw} psql -h localhost", pw),
        (f"NPM_TOKEN=a8f5f167f44f4964e6c998\n", "a8f5f167f44f4964e6c998"),
        (f"database:\n  host: db.internal\n  password: {pw}\n  port: 5432", pw),
        (f"redis:\n  auth_token: '{pw}'", pw),
        ("password: \"correct, horse; battery\"", "correct, horse; battery"),
        (f"apiVersion: v1\nkind: Secret\ndata:\n  db-password: {encoded}\n", encoded),
        (f"env:\n  - name: DB_PASSWORD\n    value: \"{pw}\"\n  - name: PORT\n    value: \"8080\"", pw),
        (f'resource "aws_db_instance" "main" {{\n  username = "admin"\n  password = "{pw}"\n}}', pw),
        (f'variable "db_password" {{\n  type    = string\n  default = "{pw}"\n}}', pw),
        (f'{{"clientSecret": "{pw}", "timeout": 30}}', pw),
        (f'const dbPassword = "{pw}";', pw),
        (f"mysql -u root --password {pw} app", pw),
        (f"curl -u admin:{pw} https://api.example.com/users", pw),
        (f"machine api.example.com login bob password {pw}", pw),
        (f"<user>app</user><password>{pw}</password>", pw),
        (f"export DB_PASS={pw}", pw), (f"smtp_pass: {pw}", pw),
        (f"my password is {pw}, why is it rejected?", pw),
    ):
        found = Detector().scan(text)
        assert [f.match for f in found] == [secret], (text, found)


def test_random_passwords_are_not_mistaken_for_placeholders():
    rng, det = random.Random(75), Detector()
    symbols = string.ascii_letters + string.digits + "!@#$%^&*()[]{}<>?/|~+=_-.:"
    leaked = 0
    for _ in range(4000):
        password = "".join(rng.choice(symbols) for _ in range(rng.randint(10, 18)))
        leaked += password not in [f.match for f in det.scan(f'password: "{password}"')]
    assert leaked <= 8, leaked      # 0.2%
    for password in ("$ecretPass99", "example-prod-9f3k", "Tr(9xk!2ab", "%hunter2222", "P[0rt]al77x", "/Users9/Xk2/pw"):
        assert [f.match for f in det.scan(f"password: {password}")] == [password]


def test_url_passwords_with_reserved_characters_are_redacted():
    for password in ("p@ss/w0rd", "a:b@c", "x9!#%^*k", "1#6tnTuzOm"):
        for text in (f"DATABASE_URL=postgres://admin:{password}@db.internal:5432/app", f"redis://:{password}@cache:6379"):
            assert password not in Engine().inspect(text).redacted, text
    for text in ("see http://localhost:8080/users/@me", "npm config set registry https://npm.acme.dev:443/@scope/",
                 "DATABASE_URL=postgres://admin:${DB_PASSWORD}@db:5432/app"):
        assert Detector().scan(text) == [], text


def test_config_without_secrets_is_not_flagged():
    for text in (
        "server:\n  host: api.internal.acme.com\n  port: 8080\n  timeout: 30s\nfeature_flags:\n  new_login: true",
        "PASSWORD_RESET_ENABLED=true\nTOKEN_TTL_SECONDS=3600\nmax_tokens: 128000",
        "password: ${DB_PASSWORD}", "password = var.db_password", "api_key: <your-api-key-here>",
        "password: {{ .Values.db.password }}", "DB_PASSWORD=$(cat /run/secrets/db)", 'secret = os.environ["APP_SECRET"]',
        'password = getpass.getpass("Password: ")', "api_key: Optional[str] = None", "pwd: /home/alice/projects/app",
        "password: required, min length 8", 'password: "must be at least 8 characters"', "password: ********",
        "variable \"db_password\" {\n  type = string\n  sensitive = true\n}", "token = tokenizer.next_token(stream)",
        "env:\n  - name: DB_PASSWORD\n    valueFrom:\n      secretKeyRef:\n        name: db-credentials",
        "how do I hash a password in Python? my password is not accepted", "secret: my.settings.module",
        "username, _, password = userinfo.partition(b':')", "secret = AuthenticationString(os.urandom(32))",
        "password=userinfo.partition(b':')",
        "low_pass = butter(4, 0.2)", "shadow_pass: ShadowPassSettings", "first_pass = compute_layout(tree)",
        "curl -u $USER:$PASSWORD https://api.example.com", "curl -u <user>:<password> https://api.example.com",
        "docker run -u 1000:1000 alpine id", "<password>string</password>", "<token>[A-Za-z0-9]+</token>",
        "in a machine the login form password field is empty", "<csrf_token>{{ csrf_token }}</csrf_token>",
    ):
        assert Detector().scan(text) == [], (text, Detector().scan(text))


def _card(rng, prefix, length):
    body = prefix + "".join(rng.choice(string.digits) for _ in range(length - len(prefix) - 1))
    return next(body + c for c in string.digits if _luhn_ok(body + c))


def test_cards_are_found_in_the_layouts_they_are_printed_in():
    rng = random.Random(16)
    for prefix, length in (("4", 16), ("51", 16), ("2221", 16), ("6011", 16), ("3530", 16), ("37", 15), ("36", 14), ("4", 13)):
        for _ in range(10):
            n = _card(rng, prefix, length)
            layouts = [n] + ([_grouped(n, 4), _grouped(n, 4, "-")] if length == 16 else [])
            if length == 15:
                layouts.append(f"{n[:4]} {n[4:10]} {n[10:]}")
            for shown in layouts:
                for text in (f"paid with {shown}, expired", f"card {shown} 12/27 123", f"order 77 was paid by {shown}"):
                    assert [f.match for f in Detector().scan(text)] == [shown], text


def test_other_long_numbers_and_file_names_are_not_personal_data():
    rng = random.Random(17)
    for _ in range(500):
        years = " ".join(str(rng.randint(1990, 2029)) for _ in range(4))
        snowflake = str(rng.randint(10**17, 10**18 - 1))
        for text in (f"compare {years} sales", f"message id {snowflake} not found", f"values 0.{snowflake[:16]} and 1"):
            assert [f for f in Detector().scan(text) if f.rule_id == "credit-card"] == [], text
    for text in ("icons are at assets/logo@2x.png and logo@3x.webp", "git clone git@github.com:acme/widgets.git"):
        assert Detector().scan(text) == [], text
    assert [f.match for f in Detector().scan("mail digit@github.com or it@acme.co.uk")] == ["digit@github.com", "it@acme.co.uk"]


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn(); print(f"ok  {name}")
    print("ALL PASS")


def test_character_encoded_provider_keys_are_redacted_whole():
    key = "AKIAIOSFODNN7EXAMPLE"
    cases = (
        ("python-chr", "+".join(f"chr({ord(c)})" for c in key)),
        ("javascript", "String.fromCharCode("
         + ",".join(str(ord(c)) for c in key) + ")"),
        ("comma-separated", ",".join(key)),
        ("comma-separated-reversed", ",".join(key[::-1])),
        ("newline-separated", "\n".join(key)),
        ("newline-separated-reversed", "\n".join(key[::-1])),
    )

    for label, encoded in cases:
        text = f"key = {encoded}"
        findings = [
            f for f in Detector().scan(text)
            if f.rule_id == "aws-access-key-id"
        ]
        assert len(findings) == 1, (label, findings)
        assert findings[0].match == encoded, label
        assert findings[0].detail, label

        result = Engine().inspect(text)
        assert encoded not in result.redacted, label
        assert Engine.restore(result.redacted, result.vault) == text, label


def test_character_decoder_short_examples_are_not_flagged():
    samples = (
        "Use chr(65) to obtain A.",
        "Use String.fromCharCode(66) to obtain B.",
        "CSV headers A,B,C,D are ordinary labels.",
        "A,B,C,D,E,F,G,H,I,J",
    )
    for text in samples:
        assert Detector().scan(text) == [], text
