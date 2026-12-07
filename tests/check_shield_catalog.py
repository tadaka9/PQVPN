#!/usr/bin/env python3
"""Keep the GUI catalog aligned with the exit-node Pi-hole helper."""

import re
import sqlite3
from pathlib import Path

root = Path(__file__).resolve().parents[1]
gui = (root / "src/monitor/pqvpn_monitor.cpp").read_text(encoding="utf-8")
helper = (root / "packaging/linux/pqvpn-exit-shield").read_text(encoding="utf-8")
policy = (root / "src/modules/dns_shield_policy.hpp").read_text(encoding="utf-8")
local_filter = (root / "src/modules/local_dns_filter.hpp").read_text(encoding="utf-8")

profiles = {
    "privacy": ("https://big.oisd.nl/",),
    "security": (
        "https://big.oisd.nl/",
        "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/tif.txt",
    ),
    "family": (
        "https://big.oisd.nl/",
        "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/tif.txt",
        "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/nsfw.txt",
        "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/gambling.txt",
    ),
    "maximum": (
        "https://big.oisd.nl/",
        "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/pro.txt",
        "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/tif.txt",
        "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/nsfw.txt",
        "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/gambling.txt",
    ),
}

for profile, urls in profiles.items():
    line, = [line for line in gui.splitlines() if f'","{profile}","' in line and "addShield(" in line]
    assert set(re.findall(r'https://[^"]+', line)) == set(urls), profile

with sqlite3.connect(":memory:") as database:
    database.executescript("""
        CREATE TABLE "group" (id INTEGER PRIMARY KEY, name TEXT UNIQUE, description TEXT, enabled INTEGER);
        CREATE TABLE adlist (id INTEGER PRIMARY KEY, address TEXT UNIQUE, enabled INTEGER, comment TEXT);
        CREATE TABLE gravity (adlist_id INTEGER);
        CREATE TABLE antigravity (adlist_id INTEGER);
        CREATE TABLE adlist_by_group (adlist_id INTEGER, group_id INTEGER, UNIQUE (adlist_id, group_id));
    """)
    provision_sql = helper.split("BEGIN IMMEDIATE;", 1)[1].split("COMMIT;", 1)[0]
    database.executescript(provision_sql.replace(r'\"', '"'))
    expected = {**profiles, "off": (), "dnscrypt": ()}
    for profile, urls in expected.items():
        group = f"PQVPN-{profile}"
        assert database.execute('SELECT enabled FROM "group" WHERE name = ?', (group,)).fetchone() == (1,)
        actual = database.execute("""
            SELECT a.address FROM adlist a
            JOIN adlist_by_group abg ON abg.adlist_id = a.id
            JOIN "group" g ON g.id = abg.group_id
            WHERE g.name = ?
        """, (group,))
        assert {address for address, in actual} == set(urls), profile

assert "pqvpn-shield-helper" not in (root / "CMakeLists.txt").read_text()
assert "pqvpn-shield-helper" not in (root / "packaging/linux/49-pqvpn-network.rules").read_text()
assert "dns-blocklists@latest/domains/" not in gui + helper
assert "eval " not in helper
assert "curl " not in helper
assert '"custom"' in gui and 'value == "custom"' in policy
assert 'return value == "custom"' in policy
assert "LocalDnsFilter" in local_filter
assert "custom" not in helper.split("case \"$profile\"")[1].split("esac")[0]
print("Shield catalog and exit-only privileged boundary are aligned")
