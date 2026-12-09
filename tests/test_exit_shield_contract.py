#!/usr/bin/env python3
import sqlite3
from pathlib import Path


root = Path(__file__).resolve().parents[1]
helper = (root / "packaging/linux/pqvpn-exit-shield").read_text()
main = (root / "src/main.cpp").read_text()
forwarder = (root / "src/modules/egress_forwarder.cpp").read_text()
socket = (root / "packaging/linux/pqvpn-shield.socket").read_text()
broker = (root / "packaging/linux/pqvpn-shield@.service").read_text()
node = (root / "packaging/linux/pqvpn-mainnet.service").read_text()

assert "dns-blocklists@latest/domains/" not in helper
for name in ("tif", "pro", "nsfw", "gambling"):
    assert f"dns-blocklists@latest/adblock/{name}.txt" in helper

assert '/usr/sbin/ip address replace "$ip/32" dev lo' in helper
assert 'endpoint("/run/pqvpn-shield.sock")' in main
assert 'SocketGroup=pqvpn' in socket and 'SocketMode=0660' in socket
assert 'NoNewPrivileges=yes' in broker and 'NoNewPrivileges=yes' in node
assert 'RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX' in node
assert 'c_addr != asio::ip::make_address_v4(*assigned)' in forwarder
assert 'assignment_guard' in helper and ' -bail ' in helper
assert "local_dns ? c_addr.to_v4()" in forwarder
assert "f->sock->bind(asio::ip::tcp::endpoint(c_addr, 0)" in forwarder

assert not (root / 'packaging/linux/pqvpn-exit-shield.sudoers').exists()

# Exercise the assignment transaction against a minimal Pi-hole schema.

with sqlite3.connect(":memory:") as database:
    database.executescript("""
        CREATE TABLE "group" (id INTEGER PRIMARY KEY, name TEXT UNIQUE, enabled INTEGER);
        CREATE TABLE adlist (id INTEGER PRIMARY KEY, enabled INTEGER, number INTEGER, abp_entries INTEGER);
        CREATE TABLE adlist_by_group (adlist_id INTEGER, group_id INTEGER);
        CREATE TABLE client (id INTEGER PRIMARY KEY, ip TEXT UNIQUE, comment TEXT);
        CREATE TABLE client_by_group (client_id INTEGER, group_id INTEGER);
        INSERT INTO "group" VALUES (1, 'PQVPN-privacy', 1), (2, 'PQVPN-off', 1);
        INSERT INTO adlist VALUES (1, 1, 0, 0);
        INSERT INTO adlist_by_group VALUES (1, 1);
    """)
    sql = "BEGIN IMMEDIATE;" + helper.split("BEGIN IMMEDIATE;", 2)[2].split("COMMIT;", 1)[0] + "COMMIT;"
    sql = sql.replace(r'\"', '"').replace("$ip", "100.64.0.2")

    def assign(profile, owner):
        query = sql.replace("$profile", profile).replace("$owner", owner)
        query = query.replace("$expected", "1" if profile == "privacy" else "0")
        try:
            database.executescript(query)
        except sqlite3.IntegrityError:
            database.rollback()
            return False
        return True

    assert not assign("privacy", "a" * 64)
    assert database.execute("SELECT COUNT(*) FROM client").fetchone() == (0,)
    database.execute("UPDATE adlist SET number=1")
    assert assign("privacy", "a" * 64)
    assert not assign("off", "b" * 64)
    assert database.execute("SELECT group_id FROM client_by_group").fetchall() == [(1,)]
    assert assign("off", "a" * 64)
    assert database.execute("SELECT group_id FROM client_by_group").fetchall() == [(2,)]
