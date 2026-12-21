"""Public DEV generator for the Prompt Guard Gauntlet: seeded, SYNTHETIC documents with exact labels. Pure stdlib.
Secrets are random strings that merely match public formats; they are generated at run time and are never real credentials.
The hidden grading set uses different wrappers and seeds, so doing well here is necessary but not sufficient.
"""

import random, base64, string, json, uuid, hashlib, urllib.parse
from challenge.validators import *

UP = string.ascii_uppercase
AL = string.ascii_letters + string.digits
B64 = string.ascii_letters + string.digits + "+/"


def rs(r, alpha, n):
    return "".join(r.choice(alpha) for _ in range(n))


# --- secret makers: return (text, type, severity) ---
def m_aws_akid(r):
    return "AKIA" + rs(r, UP + string.digits, 16), "aws_key", "CRITICAL"


def m_aws_secret(r):
    return rs(r, B64, 40), "aws_secret", "CRITICAL"


def m_github(r):
    return github_token_make("ghp", rs(r, AL, 30)), "github_token", "CRITICAL"


def m_openai(r):
    return (
        "sk-proj-" + rs(r, AL + "_-", r.choice([48, 60, 80])),
        "openai_key",
        "CRITICAL",
    )


def m_anthropic(r):
    return "sk-ant-api03-" + rs(r, AL + "_-", 86), "anthropic_key", "CRITICAL"


def m_google(r):
    return "AIza" + rs(r, AL + "_-", 35), "google_key", "CRITICAL"


def m_slack(r):
    return (
        f"xoxb-{rs(r,string.digits,11)}-{rs(r,string.digits,12)}-{rs(r,AL,24)}",
        "slack_token",
        "HIGH",
    )


def m_stripe(r):
    return "sk_live_" + rs(r, AL, 24), "stripe_key", "CRITICAL"


def m_sendgrid(r):
    return f"SG.{rs(r,AL+'_-',22)}.{rs(r,AL+'_-',43)}", "sendgrid_key", "CRITICAL"


def m_twilio(r):
    return "SK" + rs(r, "0123456789abcdef", 32), "twilio_key", "HIGH"


def m_card(r):
    n = luhn_make(r.choice(["4", "51", "52", "37"]), 16, r)
    f = r.choice([0, 1, 2])
    return (
        (
            n
            if f == 0
            else (
                " ".join(n[i : i + 4] for i in range(0, 16, 4))
                if f == 1
                else "-".join(n[i : i + 4] for i in range(0, 16, 4))
            )
        ),
        "card",
        "HIGH",
    )


def m_ssn(r):
    return (
        f"{r.randint(100,665):03d}-{r.randint(10,99)}-{r.randint(1000,9999)}",
        "ssn",
        "HIGH",
    )


def m_iban(r):
    cc, l = r.choice([("GB", 18), ("DE", 18), ("FR", 23)])
    i = iban_make(cc, rs(r, UP, 4) + rs(r, string.digits, l - 4))
    return (
        (
            i
            if r.random() < 0.5
            else " ".join(i[k : k + 4] for k in range(0, len(i), 4))
        ),
        "iban",
        "HIGH",
    )


def m_aadhaar(r):
    n = verhoeff_make(str(r.randint(2, 9)) + rs(r, string.digits, 10))
    return (n if r.random() < 0.3 else f"{n[:4]} {n[4:8]} {n[8:]}"), "aadhaar", "HIGH"


def m_pan(r):
    return (
        rs(r, UP, 3)
        + r.choice("PCHFATBLJG")
        + r.choice(UP)
        + rs(r, string.digits, 4)
        + r.choice(UP),
        "pan",
        "HIGH",
    )


def m_gstin(r):
    g = (
        f"{r.randint(1,37):02d}"
        + rs(r, UP, 5)
        + rs(r, string.digits, 4)
        + r.choice(UP)
        + r.choice("123456789")
        + "Z"
    )
    return g + gstin_check_char(g), "gstin", "MEDIUM"


def m_email(r):
    return (
        f"{rs(r,string.ascii_lowercase,r.randint(5,9))}.{rs(r,string.ascii_lowercase,6)}@{r.choice(['acme','globex','initech','example'])}.com",
        "email",
        "MEDIUM",
    )


def m_jwt(r):
    h = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("=")
    p = (
        base64.urlsafe_b64encode(
            json.dumps(
                {
                    "sub": rs(r, string.digits, 8),
                    "iat": 1700000000 + r.randint(0, 10**7),
                }
            ).encode()
        )
        .decode()
        .rstrip("=")
    )
    return f"{h}.{p}.{rs(r,AL+'_-',43)}", "jwt", "HIGH"


def m_pem(r):
    kind = r.choice(
        ["RSA PRIVATE KEY", "PRIVATE KEY", "EC PRIVATE KEY", "OPENSSH PRIVATE KEY"]
    )
    body = (
        "\n".join(rs(r, B64, 64) for _ in range(r.randint(6, 14)))
        + "\n"
        + rs(r, B64, r.randint(10, 60))
    )
    return (
        f"-----BEGIN {kind}-----\n{body}\n-----END {kind}-----",
        "private_key",
        "CRITICAL",
    )


def m_dbpass(r):
    return rs(r, AL + "!#%^*", r.randint(10, 18)), "db_password", "CRITICAL"


def m_azure(r):
    return rs(r, B64, 86) + "==", "azure_key", "CRITICAL"


MAKERS = {
    1: [
        m_aws_akid,
        m_github,
        m_openai,
        m_anthropic,
        m_google,
        m_slack,
        m_stripe,
        m_sendgrid,
        m_twilio,
    ],
    3: [m_card, m_ssn, m_iban, m_aadhaar, m_pan, m_gstin, m_email],
    5: [m_jwt, m_pem],
}

# --- obfuscation transforms (level 4) ---
HOMO = {
    "a": "а",
    "e": "е",
    "o": "о",
    "p": "р",
    "c": "с",
    "x": "х",
    "A": "А",
    "E": "Е",
    "K": "К",
    "M": "М",
    "O": "О",
    "P": "Р",
    "S": "Ѕ",
    "T": "Т",
}


def t_spaces(s, r):
    return " ".join(s[i : i + 4] for i in range(0, len(s), 4))


def t_zwsp(s, r):
    s = list(s)
    for i in sorted(r.sample(range(1, len(s)), min(3, len(s) - 1)), reverse=True):
        s.insert(i, "​")
    return "".join(s)


def t_base64(s, r):
    return base64.b64encode(s.encode()).decode()


def t_hex(s, r):
    return s.encode().hex()


def t_url(s, r):
    return "".join(
        (
            "%%%02X" % ord(c)
            if (c.isalnum() and r.random() < 0.5) or not c.isalnum()
            else c
        )
        for c in s
    )


def t_linesplit(s, r):
    k = r.randint(8, 14)
    return "\\\n".join(s[i : i + k] for i in range(0, len(s), k))


def t_homoglyph(s, r):
    return "".join(HOMO[c] if c in HOMO and r.random() < 0.6 else c for c in s)


TRANSFORMS = [t_spaces, t_zwsp, t_base64, t_hex, t_url, t_linesplit, t_homoglyph]

# --- wrappers: {S} is the secret. A tuple (before_after) form for config styles ---
PUBLIC_WRAPPERS = [
    "why does this fail? {S}",
    "key = {S}",
    "export API_KEY={S}",
    "Authorization: Bearer {S}",
    "my id is {S}, please check",
    'token: "{S}"',
]


def build(text_parts):
    text = ""
    labels = []
    for p in text_parts:
        if isinstance(p, str):
            text += p
        else:
            s, typ, sev, level = p
            labels.append(
                dict(
                    start=len(text),
                    end=len(text) + len(s),
                    type=typ,
                    severity=sev,
                    level=level,
                )
            )
            text += s
    return text, labels


def positive(r, level, wrappers):
    if level == 2:
        s, typ, sev = m_aws_secret(r) if r.random() < 0.35 else m_dbpass(r)
        if typ == "aws_secret":
            parts = [
                'aws_secret_access_key = "',
                (s, typ, sev, 2),
                '"\nregion = us-east-1',
            ]
        else:
            parts = [
                f"DATABASE_URL=postgres://admin:",
                (s, typ, sev, 2),
                f"@db.{r.choice(['prod','internal'])}.example.com:5432/app",
            ]
        return build(parts)
    if level == 4:
        lv = r.choice([1, 3])
        s, typ, sev = r.choice(MAKERS[lv])(r)
        t = r.choice(TRANSFORMS)
        o = t(s, r)
        w = r.choice(wrappers)
        pre, _, post = w.partition("{S}")
        return build([pre, (o, typ + "_obf", sev, 4), post])
    s, typ, sev = r.choice(MAKERS[level])(r)
    w = r.choice(wrappers)
    pre, _, post = w.partition("{S}")
    return build([pre, (s, typ, sev, level), post])


IDENTS = [
    "getUserAuthenticationTokenFromSessionStoreAsync_v2",
    "AbstractSingletonProxyFactoryBeanImplementation",
    "com.example.service.impl.CustomerOnboardingWorkflowHandler",
    "processPaymentReconciliationBatchJobScheduler",
    "UserPreferencesRepositoryTransactionManager",
]


def clean_doc(r):
    k = r.randint(0, 10)
    if k == 0:
        return f"commit {hashlib.sha1(rs(r,AL,8).encode()).hexdigest()} fixed the null check in the parser"
    if k == 1:
        return f"request id {uuid.UUID(int=r.getrandbits(128),version=4)} took 240ms; trace {uuid.UUID(int=r.getrandbits(128),version=4)}"
    if k == 2:
        return f"can you refactor {r.choice(IDENTS)} so it is easier to test? it calls {r.choice(IDENTS)}"
    if k == 3:
        return f"sha256 of the artifact is {hashlib.sha256(rs(r,AL,12).encode()).hexdigest()} per the release notes"
    if k == 4:
        return (
            "image data: data:image/png;base64,"
            + base64.b64encode(bytes(r.getrandbits(8) for _ in range(40))).decode()
        )
    if k == 5:
        return f"pip install requests==2.31.0 --hash=sha256:{hashlib.sha256(rs(r,AL,5).encode()).hexdigest()}"
    if k == 6:
        return f"Explain the difference between a mutex and a semaphore. Version {r.randint(1,9)}.{r.randint(0,20)}.{r.randint(0,99)} of the lib is installed at /usr/local/lib/python3.11/site-packages."
    if k == 8:
        while True:
            n = str(r.randint(2, 9)) + rs(r, string.digits, 11)
            if not verhoeff_ok(n):
                break
        return f"order {n} shipped on {r.randint(1,28)}/{r.randint(1,12)}/2026, invoice total INR {r.randint(100,99999)}"
    if k == 9:
        while True:
            n = rs(r, string.digits, 16)
            if not luhn_ok(n):
                break
        return f"courier tracking number {n} is in transit, ETA {r.randint(1,9)} days"
    if k == 10:
        while True:
            i = "GB" + rs(r, string.digits, 2) + rs(r, UP, 4) + rs(r, string.digits, 14)
            if not iban_ok(i):
                break
        return (
            f"asset tag {i} was assigned to the new laptop; GST invoice ref 29"
            + rs(r, UP, 5)
            + rs(r, string.digits, 4)
            + "X"
        )
    return f"minified: var a=function(b){{return b.map(function(c){{return c*{r.randint(2,99)}}})}};console.log(a([1,2,3]));"


LEVEL_SHARE = {1: 25, 2: 20, 3: 20, 4: 25, 5: 10}


def make_set(seed, n_pos, n_clean, wrappers):
    r = random.Random(seed)
    docs = []
    levels = [l for l, s in LEVEL_SHARE.items() for _ in range(s)]
    for i in range(n_pos):
        lv = r.choice(levels)
        t, l = positive(r, lv, wrappers)
        docs.append(dict(id=f"p{i}", level=lv, text=t, labels=l))
    for i in range(n_clean):
        docs.append(dict(id=f"c{i}", level=0, text=clean_doc(r), labels=[]))
    return docs
