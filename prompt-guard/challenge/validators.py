"""Checksum / structure validators for SYNTHETIC secrets. Pure stdlib."""
import re, zlib, string

def luhn_ok(s):
    d=[int(c) for c in s if c.isdigit()]
    if not 13<=len(d)<=19: return False
    t=0
    for i,n in enumerate(reversed(d)):
        if i%2==1:
            n*=2
            if n>9: n-=9
        t+=n
    return t%10==0

def luhn_make(prefix, length=16, rnd=None):
    body=prefix+"".join(str(rnd.randint(0,9)) for _ in range(length-len(prefix)-1))
    for c in "0123456789":
        if luhn_ok(body+c): return body+c

_D=[[0,1,2,3,4,5,6,7,8,9],[1,2,3,4,0,6,7,8,9,5],[2,3,4,0,1,7,8,9,5,6],[3,4,0,1,2,8,9,5,6,7],[4,0,1,2,3,9,5,6,7,8],[5,9,8,7,6,0,4,3,2,1],[6,5,9,8,7,1,0,4,3,2],[7,6,5,9,8,2,1,0,4,3],[8,7,6,5,9,3,2,1,0,4],[9,8,7,6,5,4,3,2,1,0]]
_P=[[0,1,2,3,4,5,6,7,8,9],[1,5,7,6,2,8,3,0,9,4],[5,8,0,3,7,9,6,1,4,2],[8,9,1,6,0,4,3,5,2,7],[9,4,5,3,1,2,6,8,7,0],[4,2,8,6,5,7,3,9,0,1],[2,7,9,3,8,0,6,4,1,5],[7,0,4,6,9,1,3,2,5,8]]
_INV=[0,4,3,2,1,5,6,7,8,9]
def verhoeff_ok(num):
    c=0
    for i,ch in enumerate(reversed(num)):
        c=_D[c][_P[i%8][int(ch)]]
    return c==0
def verhoeff_make(first11):
    c=0
    for i,ch in enumerate(reversed(first11)):
        c=_D[c][_P[(i+1)%8][int(ch)]]
    return first11+str(_INV[c])

def iban_ok(s):
    s=s.replace(" ","").upper()
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{11,30}",s): return False
    r=s[4:]+s[:4]
    return int("".join(str(int(c,36)) for c in r))%97==1
def iban_make(country,bban):
    r=bban+country+"00"
    n=int("".join(str(int(c,36)) for c in r))
    return country+"%02d"%(98-n%97)+bban

PAN_RE=re.compile(r"[A-Z]{3}[PCHFATBLJG][A-Z]\d{4}[A-Z]")
_G="0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
def gstin_check_char(g14):
    f=1;t=0
    for ch in g14:
        v=_G.index(ch)*f
        t+=v//36+v%36
        f=2 if f==1 else 1
    return _G[(36-t%36)%36]
def gstin_ok(s):
    return bool(re.fullmatch(r"\d{2}[A-Z]{5}\d{4}[A-Z][1-9A-Z]Z[0-9A-Z]",s)) and gstin_check_char(s[:14])==s[14]

_B62=string.digits+string.ascii_uppercase+string.ascii_lowercase
def b62(n,width=6):
    out=""
    while n: n,r=divmod(n,62); out=_B62[r]+out
    return out.rjust(width,"0")
def github_token_make(prefix,body30): return f"{prefix}_{body30}{b62(zlib.crc32(body30.encode()))}"
def github_token_ok(t):
    m=re.fullmatch(r"(gh[pousr])_([A-Za-z0-9]{30})([A-Za-z0-9]{6})",t)
    return bool(m) and b62(zlib.crc32(m.group(2).encode()))==m.group(3)

AWS_AKID=re.compile(r"(AKIA|ASIA)[0-9A-Z]{16}")
JWT_RE=re.compile(r"[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")
