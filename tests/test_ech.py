"""Tests of ech/ech.py against RFC 9460 (SvcParams presentation format) and
the rotation rules of its docstring, with a fake Cloudflare API."""

import importlib.util
import sys
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import pytest

DIRECTORY = Path(__file__).resolve().parent.parent / "ech"
sys.path.insert(0, str(DIRECTORY))
SPEC = importlib.util.spec_from_file_location("ech", DIRECTORY / "ech.py")
ech = importlib.util.module_from_spec(SPEC)
sys.modules["ech"] = ech
SPEC.loader.exec_module(ech)

from cloudflare import DNSRecord  # noqa: E402

NOW = datetime(2026, 12, 6, 12, 0, 0, tzinfo=timezone.utc)


@dataclass
class FakeDNS:
    records_by_name: Dict[str, List[DNSRecord]] = field(default_factory=dict)
    failing: List[str] = field(default_factory=list)
    token: str = "token"

    def records(self, name: str, type: str) -> List[DNSRecord]:
        if name in self.failing:
            raise ech.CloudflareError("failure")
        return [record for record in self.records_by_name.get(name, []) if record.type == type]

    def create(self, name: str, type: str, ttl: int, content: Optional[str] = None, data: Optional[Dict[str, Any]] = None, comment: Optional[str] = None) -> None:
        self.records_by_name.setdefault(name, []).append(DNSRecord(f"id-{name}", "zone", name, type, content or "", ttl, data or {}, comment))

    def update(self, record: DNSRecord, content: Optional[str] = None, data: Optional[Dict[str, Any]] = None) -> None:
        if data is not None:
            record.data = data

    def delete(self, record: DNSRecord) -> None:
        self.records_by_name[record.name].remove(record)


def write_key(directory: Path, created: datetime, config: str) -> Path:
    path = directory / f"ech-{created:%Y%m%d%H%M%S}.pem"
    path.write_text(f"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n-----BEGIN ECHCONFIG-----\n{config}\n-----END ECHCONFIG-----\n")
    return path


@pytest.fixture
def store(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> "ech.ECHKeyStore":
    store = ech.ECHKeyStore(tmp_path, "ech.example.org")
    counter = iter(range(100))

    def generate(now: datetime) -> "ech.ECHKey":
        path = write_key(tmp_path, now, f"TkVX{next(counter):04d}")
        return ech.ECHKey.from_path(path)

    monkeypatch.setattr(store, "generate", generate)
    return store


def rotator(store: "ech.ECHKeyStore", dns: FakeDNS, names: List[str]) -> "ech.ECHRotator":
    return ech.ECHRotator(store, dns, names, 'alpn="h3,h2" ipv4hint="192.0.2.1"', rotate_interval=timedelta(days=7), publish_delay=timedelta(minutes=10))


def https(name: str, value: str, priority: int = 1) -> DNSRecord:
    return DNSRecord(f"id-{name}-{priority}", "zone", name, "HTTPS", "", 3600, {"priority": priority, "target": ".", "value": value})


class TestSvcParams:
    def test_round_trip_keeps_order_and_values(self) -> None:
        text = 'alpn="h3,h2,http/1.1" ipv4hint="192.0.2.1" ipv6hint="2001:db8::1" ech="AEX="'
        assert ech.SvcParams.parse(text).format() == text

    def test_unquoted_values_and_keys_without_value(self) -> None:
        params = ech.SvcParams.parse("alpn=h2 no-default-alpn port=8443")
        assert params.get("alpn") == "h2"
        assert params.get("port") == "8443"
        assert ("no-default-alpn", None) in params.params
        assert params.format() == 'alpn="h2" no-default-alpn port="8443"'

    def test_keys_are_case_insensitive(self) -> None:
        # RFC 9460 section 2.1: SvcParamKeys are lowercase; parse them so.
        assert ech.SvcParams.parse('ECH="AAAA"').get("ech") == "AAAA"

    def test_set_replaces_only_ech(self) -> None:
        params = ech.SvcParams.parse('alpn="h3" ech="OLD" ipv4hint="192.0.2.1"')
        params.set("ech", "NEW")
        assert params.format() == 'alpn="h3" ech="NEW" ipv4hint="192.0.2.1"'

    def test_set_appends_missing_key(self) -> None:
        params = ech.SvcParams.parse('alpn="h3"')
        params.set("ech", "NEW")
        assert params.format() == 'alpn="h3" ech="NEW"'

    def test_invalid_text_is_rejected(self) -> None:
        with pytest.raises(ValueError):
            ech.SvcParams.parse('alpn="h3')


class TestECHKey:
    def test_name_is_utc_creation_time(self, tmp_path: Path) -> None:
        key = ech.ECHKey.from_path(write_key(tmp_path, NOW, "AAAA"))
        assert key.created == NOW

    def test_other_files_are_ignored(self, tmp_path: Path) -> None:
        assert ech.ECHKey.from_path(tmp_path / "ech-20261206120000.pem.tmp") is None
        assert ech.ECHKey.from_path(tmp_path / "ech.pem") is None

    def test_config_list_is_the_ECHCONFIG_block(self, tmp_path: Path) -> None:
        key = ech.ECHKey.from_path(write_key(tmp_path, NOW, "AED+DQA8"))
        assert key.config_list() == "AED+DQA8"

    def test_config_list_must_be_base64(self, tmp_path: Path) -> None:
        key = ech.ECHKey.from_path(write_key(tmp_path, NOW, "not base64!"))
        with pytest.raises(ValueError):
            key.config_list()


class TestRotation:
    def test_first_key_is_generated(self, store: "ech.ECHKeyStore") -> None:
        rotator(store, FakeDNS(), ["example.org"]).check(NOW)
        assert len(store.keys()) == 1

    def test_new_key_is_not_published_before_the_delay(self, store: "ech.ECHKeyStore", tmp_path: Path) -> None:
        write_key(tmp_path, NOW - timedelta(minutes=5), "TkVX")
        dns = FakeDNS({"example.org": [https("example.org", 'alpn="h3" ech="T0xE"')]})
        rotator(store, dns, ["example.org"]).check(NOW)
        assert dns.records_by_name["example.org"][0].data["value"] == 'alpn="h3" ech="T0xE"'

    def test_key_is_published_keeping_other_params(self, store: "ech.ECHKeyStore", tmp_path: Path) -> None:
        write_key(tmp_path, NOW - timedelta(hours=1), "TkVX")
        dns = FakeDNS({"example.org": [https("example.org", 'alpn="h3" ipv6hint="2001:db8::1" ech="T0xE"')]})
        rotator(store, dns, ["example.org"]).check(NOW)
        assert dns.records_by_name["example.org"][0].data == {"priority": 1, "target": ".", "value": 'alpn="h3" ipv6hint="2001:db8::1" ech="TkVX"'}

    def test_missing_record_is_created_with_the_params(self, store: "ech.ECHKeyStore", tmp_path: Path) -> None:
        write_key(tmp_path, NOW - timedelta(hours=1), "TkVX")
        dns = FakeDNS()
        rotator(store, dns, ["www.example.org"]).check(NOW)
        (record,) = dns.records_by_name["www.example.org"]
        assert record.data == {"priority": 1, "target": ".", "value": 'alpn="h3,h2" ipv4hint="192.0.2.1" ech="TkVX"'}

    def test_alias_mode_records_are_left_alone(self, store: "ech.ECHKeyStore", tmp_path: Path) -> None:
        write_key(tmp_path, NOW - timedelta(hours=1), "TkVX")
        alias = DNSRecord("id", "zone", "example.org", "HTTPS", "", 3600, {"priority": 0, "target": "other.example.org.", "value": ""})
        dns = FakeDNS({"example.org": [alias]})
        rotator(store, dns, ["example.org"]).check(NOW)
        assert alias.data == {"priority": 0, "target": "other.example.org.", "value": ""}

    def test_rotation_keeps_the_previous_key(self, store: "ech.ECHKeyStore", tmp_path: Path) -> None:
        write_key(tmp_path, NOW - timedelta(days=20), "T0xE")
        write_key(tmp_path, NOW - timedelta(days=8), "Q1VS")
        rotator(store, FakeDNS(), ["example.org"]).check(NOW)
        keys = store.keys()
        assert [key.created for key in keys] == [NOW, NOW - timedelta(days=8)]

    def test_no_rotation_while_publishing_fails(self, store: "ech.ECHKeyStore", tmp_path: Path) -> None:
        write_key(tmp_path, NOW - timedelta(days=20), "T0xE")
        write_key(tmp_path, NOW - timedelta(days=8), "Q1VS")
        dns = FakeDNS(failing=["b.example.org"])
        rotator(store, dns, ["a.example.org", "b.example.org"]).check(NOW)
        assert len(store.keys()) == 2
        assert dns.records_by_name["a.example.org"][0].data["value"].endswith('ech="Q1VS"')

    def test_no_rotation_before_the_interval(self, store: "ech.ECHKeyStore", tmp_path: Path) -> None:
        write_key(tmp_path, NOW - timedelta(days=6), "Q1VS")
        rotator(store, FakeDNS(), ["example.org"]).check(NOW)
        assert len(store.keys()) == 1

    def test_print(self, store: "ech.ECHKeyStore", tmp_path: Path) -> None:
        write_key(tmp_path, NOW, "TkVX")
        assert rotator(store, FakeDNS(), ["example.org"]).records() == ['example.org. HTTPS 1 . alpn="h3,h2" ipv4hint="192.0.2.1" ech="TkVX"']

    def test_manual_rotate_refuses_an_unpublished_key(self, store: "ech.ECHKeyStore", tmp_path: Path) -> None:
        write_key(tmp_path, NOW - timedelta(days=1), "T0xE")
        write_key(tmp_path, NOW - timedelta(minutes=1), "Q1VS")
        with pytest.raises(ValueError):
            rotator(store, FakeDNS(), ["example.org"]).rotate(NOW)
        assert len(store.keys()) == 2

    def test_manual_rotate_publishes_first(self, store: "ech.ECHKeyStore", tmp_path: Path) -> None:
        write_key(tmp_path, NOW - timedelta(days=1), "Q1VS")
        dns = FakeDNS()
        rotator(store, dns, ["example.org"]).rotate(NOW)
        assert dns.records_by_name["example.org"][0].data["value"].endswith('ech="Q1VS"')
        assert len(store.keys()) == 2


def test_invalid_generated_key_is_not_installed(tmp_path: Path) -> None:
    script = tmp_path / "fake-openssl"
    script.write_text('#!/bin/sh\nwhile [ "$1" != "-out" ]; do shift; done\nprintf -- "-----BEGIN ECHCONFIG-----\\nnot base64!\\n-----END ECHCONFIG-----\\n" > "$2"\n')
    script.chmod(0o755)
    keys = tmp_path / "keys"
    keys.mkdir()
    store = ech.ECHKeyStore(keys, "ech.example.org", openssl=[str(script)])
    with pytest.raises(ValueError):
        store.generate(NOW)
    assert list(keys.iterdir()) == []
