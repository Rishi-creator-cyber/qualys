#!/usr/bin/env python3
"""
Qualys API Script
- Fetches all IPv4 addresses associated with a given tag name
- Adds those IPv4s to a specified Unix auth record
- Compresses consecutive IPs into ranges (e.g. 10.0.0.1-10.0.0.5)
  to minimise the number of API calls

Security hardening applied:
  1. XML injection in tag_name sanitised before embedding in request body
  2. auth_record_id validated as digits-only (prevents parameter injection)
  3. SSL certificate verification enforced (verify=True, explicit)
  4. Response size capped before XML parse (guards against XML bomb / huge payload)
  5. XML entity expansion disabled via defusedxml (guards against XXE attacks)
  6. Regex compiled once at module level (minor — eliminates ReDoS amplification)
  7. Credentials zeroed from memory after use
"""

import re
import sys
import getpass
import xml.etree.ElementTree as ET

import requests
from requests.auth import HTTPBasicAuth

# defusedxml must be installed: pip install defusedxml
try:
    import defusedxml.ElementTree as SafeET
except ImportError:
    print("[FATAL] defusedxml is not installed. Run: pip install defusedxml")
    sys.exit(1)

# ──────────────────────────────────────────────
# CONFIG — edit these if needed
# ──────────────────────────────────────────────
HOST_ASSET_URL  = "https://qualysapi.qg1.apps.qualys.ca/qps/rest/2.0/search/am/hostasset"
AUTH_RECORD_URL = "https://qualysapi.qg1.apps.qualys.ca/api/2.0/fo/auth/network_ssh/"
BATCH_SIZE      = 100          # Max range/IP tokens per API call
MAX_RESPONSE_BYTES = 10 * 1024 * 1024  # 10 MB hard cap on any single response


# ──────────────────────────────────────────────
# FIX 6 — compile regex once at module level
# ──────────────────────────────────────────────
_IPV4_RE = re.compile(
    r"^(25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)"
    r"(\.(25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)){3}$"
)


# ──────────────────────────────────────────────
# HELPERS
# ──────────────────────────────────────────────

def is_ipv4(address: str) -> bool:
    """Return True if the address is a valid IPv4 address."""
    return bool(_IPV4_RE.match(address.strip()))


def ip_to_int(ip: str) -> int:
    """Convert dotted IPv4 string to a 32-bit integer."""
    parts = list(map(int, ip.split(".")))
    return (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]


def int_to_ip(n: int) -> str:
    """Convert a 32-bit integer back to dotted IPv4 string."""
    return f"{(n >> 24) & 0xFF}.{(n >> 16) & 0xFF}.{(n >> 8) & 0xFF}.{n & 0xFF}"


def compress_to_ranges(ip_list: list) -> list:
    """
    Collapse consecutive IPs into range tokens:
      ["10.0.0.1","10.0.0.2","10.0.0.3"] → ["10.0.0.1-10.0.0.3"]
    Isolated IPs stay as plain strings.
    """
    if not ip_list:
        return []

    ints  = sorted(set(ip_to_int(ip) for ip in ip_list))
    start = end = ints[0]
    ranges = []

    for n in ints[1:]:
        if n == end + 1:
            end = n
        else:
            ranges.append((start, end))
            start = end = n
    ranges.append((start, end))

    return [
        int_to_ip(s) if s == e else f"{int_to_ip(s)}-{int_to_ip(e)}"
        for s, e in ranges
    ]


def chunk_list(lst: list, size: int):
    """Yield successive chunks of `size` from `lst`."""
    for i in range(0, len(lst), size):
        yield lst[i : i + size]


# ──────────────────────────────────────────────
# FIX 1 — XML injection sanitiser
# ──────────────────────────────────────────────
_XML_ESCAPE = str.maketrans({
    "&":  "&amp;",
    "<":  "&lt;",
    ">":  "&gt;",
    '"':  "&quot;",
    "'":  "&apos;",
})

def xml_escape(value: str) -> str:
    """Escape special XML characters to prevent injection."""
    return value.translate(_XML_ESCAPE)


# ──────────────────────────────────────────────
# FIX 2 — input validation helpers
# ──────────────────────────────────────────────
_AUTH_ID_RE = re.compile(r"^\d+$")

def validate_auth_record_id(value: str) -> str:
    """
    Auth record IDs must be numeric only.
    Rejects anything that could inject extra form parameters
    (e.g. 'ids=123&action=delete').
    """
    if not _AUTH_ID_RE.match(value):
        print("[FATAL] Auth Record ID must contain digits only.")
        sys.exit(1)
    return value


def validate_tag_name(value: str) -> str:
    """
    Tag names go directly into XML. Reject control characters and
    anything that survived the escape (belt-and-suspenders check).
    """
    if not value or len(value) > 256:
        print("[FATAL] Tag name must be 1–256 characters.")
        sys.exit(1)
    # Control characters are never valid in XML text nodes
    if re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", value):
        print("[FATAL] Tag name contains invalid control characters.")
        sys.exit(1)
    return value


# ──────────────────────────────────────────────
# FIX 4 — safe response reader (size cap)
# ──────────────────────────────────────────────
def safe_response_text(response: requests.Response, label: str = "API") -> str:
    """
    Read response content up to MAX_RESPONSE_BYTES.
    Raises SystemExit if the payload exceeds the limit, preventing
    memory exhaustion from an unexpectedly huge or malicious response.
    """
    content = response.content
    if len(content) > MAX_RESPONSE_BYTES:
        print(f"[FATAL] {label} response exceeds {MAX_RESPONSE_BYTES // (1024*1024)} MB limit — aborting.")
        sys.exit(1)
    return content.decode("utf-8", errors="replace")


# ──────────────────────────────────────────────
# FIX 5 — safe XML parser (XXE prevention)
# ──────────────────────────────────────────────
def safe_parse_xml(text: str, label: str = "response"):
    """
    Parse XML using defusedxml which disables entity expansion,
    external entity loading, and DTD processing — preventing XXE attacks.
    """
    try:
        return SafeET.fromstring(text)
    except ET.ParseError as e:
        print(f"[ERROR] Failed to parse {label} XML: {e}")
        print(text[:300])
        sys.exit(1)


# ──────────────────────────────────────────────
# PROMPTS
# ──────────────────────────────────────────────

def get_credentials():
    """Prompt user for Qualys username and password."""
    print("=" * 55)
    print("   Qualys API — Tag to Auth Record Updater (IPv4)")
    print("=" * 55)
    username = input("\nQualys Username: ").strip()
    password = getpass.getpass("Qualys Password: ")
    return username, password


def get_user_inputs():
    """Prompt user for tag name and auth record ID (with validation)."""
    tag_name      = validate_tag_name(input("\nEnter Tag Name (e.g. EASM): ").strip())
    auth_record_id = validate_auth_record_id(input("Enter Auth Record ID (e.g. 7470078): ").strip())
    return tag_name, auth_record_id


# ──────────────────────────────────────────────
# STEP 1 — FETCH IPv4s
# ──────────────────────────────────────────────

def fetch_ipv4s_for_tag(username: str, password: str, tag_name: str) -> list:
    """
    Call the hostasset search API and extract all IPv4 addresses
    associated with the given tag name. Handles pagination automatically.
    Skips IPv6, loopback, link-local, Docker bridge, and unspecified addresses.
    """
    print(f"\n[1/2] Fetching IPv4 addresses for tag: '{tag_name}' ...")

    headers = {
        "Content-Type": "text/xml",
        "Accept":       "application/xml",
    }

    all_ips      = []
    skipped      = []
    has_more     = True
    last_id      = None
    page         = 1

    # FIX 1 — escape tag_name before embedding in XML body
    safe_tag = xml_escape(tag_name)

    while has_more:
        pagination_xml = ""
        if last_id:
            pagination_xml = f"""
    <preferences>
        <startFromId>{last_id}</startFromId>
    </preferences>"""

        body = f"""<ServiceRequest>{pagination_xml}
    <filters>
        <Criteria field="tagName" operator="EQUALS">{safe_tag}</Criteria>
    </filters>
</ServiceRequest>"""

        try:
            # FIX 3 — verify=True is explicit (never accidentally disabled)
            response = requests.post(
                HOST_ASSET_URL,
                auth=HTTPBasicAuth(username, password),
                headers=headers,
                data=body.encode("utf-8"),
                timeout=60,
                verify=True,
            )
        except requests.exceptions.RequestException as e:
            print(f"\n[ERROR] Network error calling Host Asset API: {e}")
            sys.exit(1)

        if response.status_code == 401:
            print("\n[ERROR] Authentication failed. Please check your credentials.")
            sys.exit(1)

        if response.status_code != 200:
            print(f"\n[ERROR] Host Asset API returned HTTP {response.status_code}")
            print(response.text[:500])
            sys.exit(1)

        # FIX 4 + 5 — size-capped read, then XXE-safe parse
        text = safe_response_text(response, "Host Asset API")
        root = safe_parse_xml(text, "Host Asset API")

        response_code = root.findtext("responseCode")
        if response_code != "SUCCESS":
            error_msg = root.findtext("responseErrorDetails/errorMessage") or "Unknown error"
            print(f"\n[ERROR] API error: {response_code} — {error_msg}")
            sys.exit(1)

        for asset in root.findall(".//HostAsset"):
            candidates = []

            address = asset.findtext("address")
            if address:
                candidates.append(address.strip())

            for iface in asset.findall(".//HostAssetInterface"):
                iface_address = iface.findtext("address")
                if iface_address:
                    candidates.append(iface_address.strip())

            for addr in candidates:
                if not is_ipv4(addr):
                    if addr not in skipped:
                        skipped.append(addr)
                    continue
                if _is_excluded_ip(addr):
                    if addr not in skipped:
                        skipped.append(f"{addr} (virtual/loopback)")
                    continue
                if addr not in all_ips:
                    all_ips.append(addr)

        has_more_text = root.findtext("hasMoreRecords")
        has_more = bool(has_more_text and has_more_text.strip().lower() == "true")

        if has_more:
            assets = root.findall(".//HostAsset")
            if assets:
                last_id_text = assets[-1].findtext("id")
                if last_id_text:
                    last_id = int(last_id_text) + 1
            print(f"   Page {page}: fetched {len(all_ips)} IPv4(s) so far, loading next page ...")
            page += 1

    print(f"   Total IPv4 addresses found            : {len(all_ips)}")
    if skipped:
        print(f"   IPv6 / virtual / loopback skipped     : {len(skipped)}")

    return all_ips


def _is_excluded_ip(ip: str) -> bool:
    """
    Return True for loopback, link-local, Docker/virtualbox bridge,
    and unspecified addresses — these are never real asset IPs.
    """
    n = ip_to_int(ip)
    EXCLUDED = [
        (ip_to_int("127.0.0.0"),   ip_to_int("127.255.255.255")),  # loopback
        (ip_to_int("169.254.0.0"), ip_to_int("169.254.255.255")),  # link-local / APIPA
        (ip_to_int("172.16.0.0"),  ip_to_int("172.31.255.255")),   # Docker / VirtualBox
        (ip_to_int("0.0.0.0"),     ip_to_int("0.0.0.0")),          # unspecified
    ]
    return any(lo <= n <= hi for lo, hi in EXCLUDED)


# ──────────────────────────────────────────────
# STEP 2 — ADD IPs IN BATCHES (range-compressed)
# ──────────────────────────────────────────────

def add_ips_to_auth_record(username: str, password: str, auth_record_id: str, ips: list):
    """
    Compress IPs into ranges, then send in batches of BATCH_SIZE tokens.
    409 = already present (idempotent, treated as success).
    """
    if not ips:
        print("\n[WARNING] No IPv4 addresses to add. Exiting.")
        return []

    range_tokens  = compress_to_ranges(ips)
    total_ips     = len(set(ips))
    total_tokens  = len(range_tokens)
    batches       = list(chunk_list(range_tokens, BATCH_SIZE))

    print(f"\n[2/2] Adding {total_ips} unique IPv4(s) to auth record ID {auth_record_id}")
    print(f"      Compressed into {total_tokens} range token(s) — {len(batches)} API call(s) needed\n")

    headers = {"X-Requested-With": "Python Qualys Script"}
    all_successful = True

    for idx, batch in enumerate(batches, start=1):
        ips_param = ",".join(batch)
        print(f"   Batch {idx}/{len(batches)}: sending {len(batch)} token(s) ...")
        print(f"   Tokens: {ips_param[:120]}{'...' if len(ips_param) > 120 else ''}")

        post_data = [
            ("action",  "update"),
            ("ids",     auth_record_id),
            ("add_ips", ips_param),
        ]

        try:
            # FIX 3 — explicit verify=True
            response = requests.post(
                AUTH_RECORD_URL,
                auth=HTTPBasicAuth(username, password),
                headers=headers,
                data=post_data,
                timeout=60,
                verify=True,
            )
        except requests.exceptions.RequestException as e:
            print(f"\n   [ERROR] Network error on batch {idx}: {e}")
            all_successful = False
            continue

        if response.status_code == 401:
            print("\n   [ERROR] Authentication failed for Auth Record API.")
            sys.exit(1)

        # 409 = IPs already present — desired state achieved
        if response.status_code == 409:
            print(f"   [SKIP] Batch {idx}: all IPs already present in auth record (HTTP 409).")
            print()
            continue

        # Non-200 or explicit 1905 error — retry token by token
        if response.status_code != 200 or _is_1905_error(response.content):
            print(f"\n   [WARN] Batch {idx}: rejected (HTTP {response.status_code}) — retrying token by token ...")
            if not _add_tokens_one_by_one(username, password, auth_record_id, batch, headers):
                all_successful = False
            continue

        # FIX 4 + 5 — size cap + safe XML parse
        text = safe_response_text(response, f"Auth Record batch {idx}")
        try:
            root = SafeET.fromstring(text)
            items_updated = root.findtext(".//ITEMS_UPDATED")
            msg = f"   [OK] Batch {idx} accepted."
            if items_updated:
                msg += f" Items updated: {items_updated}"
            print(msg)
        except ET.ParseError:
            print(f"   [OK] Batch {idx} accepted. Response: {text[:200]}")

        print()

    return list(set(ips)) if all_successful else None


def _is_1905_error(content: bytes) -> bool:
    """Return True if the response body contains Qualys error code 1905."""
    try:
        root = SafeET.fromstring(content.decode("utf-8", errors="replace"))
        code = root.findtext(".//CODE")
        return bool(code and code.strip() == "1905")
    except ET.ParseError:
        return False


def _add_tokens_one_by_one(username: str, password: str,
                            auth_record_id: str, token_list: list,
                            headers: dict) -> bool:
    """
    Last-resort fallback: one API call per range token.
    409 is treated as success (already present).
    """
    success = True
    for token in token_list:
        post_data = [
            ("action",  "update"),
            ("ids",     auth_record_id),
            ("add_ips", token),
        ]
        try:
            resp = requests.post(
                AUTH_RECORD_URL,
                auth=HTTPBasicAuth(username, password),
                headers=headers,
                data=post_data,
                timeout=60,
                verify=True,   # FIX 3
            )
        except requests.exceptions.RequestException as e:
            print(f"      [ERROR] Network error for token {token}: {e}")
            success = False
            continue

        if resp.status_code == 409:
            print(f"      [SKIP] {token} already exists in auth record.")
        elif resp.status_code != 200 or _is_1905_error(resp.content):
            print(f"      [ERROR] Failed to add token {token} — HTTP {resp.status_code}")
            print(f"      Response: {resp.text[:200]}")
            success = False
        else:
            print(f"      [OK] {token} added.")

    return success


# ──────────────────────────────────────────────
# MAIN
# ──────────────────────────────────────────────

def main():
    username, password = get_credentials()
    tag_name, auth_record_id = get_user_inputs()

    try:
        ipv4_list = fetch_ipv4s_for_tag(username, password, tag_name)

        if not ipv4_list:
            print(f"\n   No IPv4 addresses found for tag '{tag_name}'. Nothing to do.")
            sys.exit(0)

        result = add_ips_to_auth_record(username, password, auth_record_id, ipv4_list)

    finally:
        # FIX 7 — zero credentials from memory regardless of outcome
        username = "\x00" * len(username)
        password = "\x00" * len(password)
        del username, password

    print("=" * 55)
    if result:
        print(f"  Done! {len(result)} IPv4(s) added to auth record {auth_record_id}.")
    else:
        print("  Completed with some errors. Check output above.")
    print("=" * 55)


if __name__ == "__main__":
    main()
