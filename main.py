"""rilew - pem split for TLS certificates, in Python"""
import base64
import re
import sys
from datetime import datetime, timezone

NAME = "rilew"
NOUN = "certificate"


_PEM = re.compile(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.DOTALL)


def split_units(text):
    return _PEM.findall(text)


def _pem_lines(unit):
    lines = [l.strip() for l in unit.strip().splitlines() if l.strip()]
    return lines[1:-1]


def _tlv(buf, pos):
    length = buf[pos + 1]
    pos += 2
    if length & 0x80:
        count = length & 0x7F
        length = int.from_bytes(buf[pos:pos + count], "big")
        pos += count
    if pos + length > len(buf):
        raise IndexError("length runs past the end of the data")
    return buf[pos:pos + length], pos + length


def _kids(buf):
    out, pos = [], 0
    while pos < len(buf):
        start = pos
        tag = buf[pos]
        content, end = _tlv(buf, pos)
        out.append((tag, content, buf[start:end]))
        pos = end
    return out


def _oid(raw):
    parts, value = [raw[0] // 40, raw[0] % 40], 0
    for byte in raw[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(value)
            value = 0
    return ".".join(str(p) for p in parts)


def _time(tag, raw):
    text = raw.decode("ascii").rstrip("Z")
    if tag == 0x17:
        text = ("19" if int(text[:2]) >= 50 else "20") + text
    year, month, day = int(text[0:4]), int(text[4:6]), int(text[6:8])
    hour, minute, second = int(text[8:10]), int(text[10:12]), int(text[12:14])
    return datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc)


def _cert(unit):
    try:
        der = base64.b64decode("".join(_pem_lines(unit)), validate=True)
        body = _kids(_kids(der)[0][1])
        tbs = _kids(body[0][1])
        i = 1 if tbs[0][0] == 0xA0 else 0
        valid = _kids(tbs[i + 3][1])
        exts = {}
        for tag, content, raw in tbs[i + 6:]:
            if tag == 0xA3:
                for _, ext, _ in _kids(_kids(content)[0][1]):
                    parts = _kids(ext)
                    exts[_oid(parts[0][1])] = parts[-1][1]
        return {
            "serial": tbs[i][1],
            "sigoid": _oid(_kids(tbs[i + 1][1])[0][1]),
            "issuer": tbs[i + 2][2],
            "not_before": _time(valid[0][0], valid[0][1]),
            "not_after": _time(valid[1][0], valid[1][1]),
            "subject": tbs[i + 4][2],
            "exts": exts,
        }
    except (ValueError, IndexError, TypeError, UnicodeError):
        return None


def _now():
    return datetime.now(timezone.utc)


def check_pem_split(unit, n, units):
    lines = _pem_lines(unit)
    try:
        base64.b64decode("".join(lines), validate=True)
    except ValueError:
        return "base64 body is not valid"
    if _cert(unit) is None:
        return "body decodes but is not a DER certificate"
    if any(len(l) != 64 for l in lines[:-1]) or len(lines[-1]) > 64:
        return "base64 lines are not 64 columns wide (RFC 7468)"
    return None


def fix_pem_wrap(unit):
    body = "".join(_pem_lines(unit))
    wrapped = [body[i:i + 64] for i in range(0, len(body), 64)]
    return "\n".join(["-----BEGIN CERTIFICATE-----"] + wrapped + ["-----END CERTIFICATE-----"])


MAX_DAYS = 398


def check_lifetime(unit, n, units):
    cert = _cert(unit)
    if cert is None:
        return None
    days = (cert["not_after"] - cert["not_before"]).days
    if days > MAX_DAYS:
        return "valid for %d days; public certificates are capped at %d" % (days, MAX_DAYS)
    return None


RULES = [
    ("pem_split", check_pem_split),
    ("lifetime", check_lifetime),
]


def read_source(path):
    with open(path, encoding="utf-8", errors="replace") as handle:
        return handle.read()


def run(args: list[str]) -> int:
    paths = []
    for arg in args:
        if arg.startswith("-"):
            print("%s: unknown option %s" % (NAME, arg), file=sys.stderr)
            return 2
        paths.append(arg)
    if len(paths) != 1:
        print("usage: rilew [options] <file>", file=sys.stderr)
        return 2
    try:
        text = read_source(paths[0])
    except OSError as exc:
        print("%s: cannot read %s: %s" % (NAME, paths[0], exc.strerror or exc), file=sys.stderr)
        return 2
    units = split_units(text)
    found = 0
    for n, unit in enumerate(units):
        for rule_id, check in RULES:
            message = check(unit, n, units)
            if message:
                found += 1
                print("%s [note] %s #%d: %s" % (NAME, NOUN, n + 1, message))
    return 1 if found else 0


if __name__ == "__main__":
    raise SystemExit(run(sys.argv[1:]))
