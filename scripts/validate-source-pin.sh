#!/usr/bin/env bash
# Shared fail-closed validator for vendor archive URL and SHA-512 pin inputs.
# Used by both images/build.sh and scripts/upgrade-cli.sh.
set -euo pipefail

url_label="archive URL"
sha512_label="archive SHA-512"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --url-label) url_label=${2:-}; shift 2 ;;
    --sha512-label) sha512_label=${2:-}; shift 2 ;;
    --) shift; break ;;
    -*) echo "Unknown option: $1" >&2; exit 2 ;;
    *) break ;;
  esac
done

if [[ $# -ne 2 ]]; then
  echo "Usage: scripts/validate-source-pin.sh [--url-label <label>] [--sha512-label <label>] <url> <sha512>" >&2
  exit 2
fi

raw_url=$1
expected_b64=$2

if ! command -v python3 >/dev/null 2>&1; then
  echo "python3 is required to validate archive pins." >&2
  exit 2
fi

exec python3 - "$url_label" "$sha512_label" "$raw_url" "$expected_b64" <<'PY'
import base64
import binascii
import ipaddress
import re
import sys
from urllib.parse import urlsplit

url_label, sha512_label, raw_url, expected_b64 = sys.argv[1:5]

LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")


def fail_url() -> None:
    print(
        f"Invalid {url_label}: must be a credential-free https:// URL with a valid authority and path, and without query or fragment.",
        file=sys.stderr,
    )
    sys.exit(2)


def fail_sha512() -> None:
    print(
        f"Invalid {sha512_label}: must be a base64-encoded 64-byte SHA-512 digest.",
        file=sys.stderr,
    )
    sys.exit(2)


if (
    not raw_url
    or not raw_url.startswith("https://")
    or any(ord(ch) <= 0x20 or ord(ch) >= 0x7F for ch in raw_url)
    or "?" in raw_url
    or "#" in raw_url
    or "\\" in raw_url
):
    fail_url()

try:
    parsed = urlsplit(raw_url)
    port = parsed.port
except ValueError:
    fail_url()

if (
    parsed.scheme != "https"
    or not parsed.netloc
    or not parsed.hostname
    or parsed.username is not None
    or parsed.password is not None
    or "@" in parsed.netloc
    or parsed.query != ""
    or parsed.fragment != ""
    or not parsed.path.startswith("/")
    or parsed.path == "/"
):
    fail_url()

netloc = parsed.netloc
if netloc.startswith("["):
    close_idx = netloc.find("]")
    if close_idx <= 1:
        fail_url()
    host_part = netloc[1:close_idx]
    rest = netloc[close_idx + 1 :]
    try:
        ipaddress.IPv6Address(host_part)
    except ValueError:
        fail_url()
    if rest == "":
        if port is not None:
            fail_url()
    elif rest.startswith(":"):
        port_text = rest[1:]
        if not port_text or not port_text.isascii() or not port_text.isdigit():
            fail_url()
        port_num = int(port_text)
        if port_num < 1 or port_num > 65535 or port != port_num:
            fail_url()
    else:
        fail_url()
else:
    if "[" in netloc or "]" in netloc:
        fail_url()
    colon_count = netloc.count(":")
    if colon_count == 0:
        host_part = netloc
        if port is not None:
            fail_url()
    elif colon_count == 1:
        host_part, port_text = netloc.split(":", 1)
        if not port_text or not port_text.isascii() or not port_text.isdigit():
            fail_url()
        port_num = int(port_text)
        if port_num < 1 or port_num > 65535 or port != port_num:
            fail_url()
    else:
        fail_url()

    if not host_part or len(host_part) > 253 or host_part.startswith(".") or host_part.endswith("."):
        fail_url()
    labels = host_part.split(".")
    if any(not LABEL_RE.match(label) for label in labels):
        fail_url()
    if all(label.isdigit() for label in labels):
        try:
            ipaddress.IPv4Address(host_part)
        except ValueError:
            fail_url()

if not expected_b64 or any(ord(ch) <= 0x20 or ord(ch) >= 0x7F for ch in expected_b64):
    fail_sha512()
try:
    decoded = base64.b64decode(expected_b64.encode("ascii"), validate=True)
except (UnicodeEncodeError, binascii.Error):
    fail_sha512()
if len(decoded) != 64 or base64.b64encode(decoded).decode("ascii") != expected_b64:
    fail_sha512()
PY
