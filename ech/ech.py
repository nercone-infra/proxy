"""Rotates the ECH (RFC 9849) keys of nginx and publishes them in the DNS
HTTPS records (RFC 9460, RFC 9848) through the Cloudflare API.

Keys are files ech-YYYYMMDDHHMMSS.pem (UTC creation time) in ECH_DIRECTORY;
nginx loads the newest two (nginx/entrypoint.sh). Every ECH_CHECK_INTERVAL:

1. Without a key, a key is generated.
2. Once the newest key is ECH_PUBLISH_DELAY old (nginx has loaded it), every
   name of ECH_HTTPS_NAMES gets it: the ech parameter of its HTTPS records is
   replaced, and a name without an HTTPS record gets one with
   ECH_HTTPS_PARAMS.
3. Once the newest key is ECH_ROTATE_INTERVAL old and published everywhere, a
   new key is generated and keys older than the previous one are removed.
   The previous key stays loaded for clients with cached records.

    ech.py run      the loop above
    ech.py check    one pass
    ech.py rotate   generates a new key now (published by the next pass)
    ech.py print    prints the HTTPS records of the newest key
"""

import base64
import os
import re
import subprocess
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import List, Optional, Tuple

from cloudflare import CloudflareDNS, CloudflareError


@dataclass
class SvcParams:
    """The SvcParams of an HTTPS record in presentation format (RFC 9460
    section 2.1), e.g. `alpn="h3,h2" ech="..."`, keeping their order."""

    PATTERN = re.compile(r'\s*([A-Za-z0-9-]+)(?:=("(?:[^"\\]|\\.)*"|[^\s"]*))?')

    params: List[Tuple[str, Optional[str]]] = field(default_factory=list)

    @classmethod
    def parse(cls, text: str) -> "SvcParams":
        params: List[Tuple[str, Optional[str]]] = []
        position = 0
        text = text.strip()
        while position < len(text):
            match = cls.PATTERN.match(text, position)
            if match is None or match.end() == position:
                raise ValueError(f"invalid SvcParams: {text!r}")
            key, value = match.group(1).lower(), match.group(2)
            if value is not None and value.startswith('"'):
                value = value[1:-1]
            params.append((key, value))
            position = match.end()
        return cls(params)

    def format(self) -> str:
        return " ".join(key if value is None else f'{key}="{value}"' for key, value in self.params)

    def get(self, key: str) -> Optional[str]:
        for name, value in self.params:
            if name == key:
                return value
        return None

    def set(self, key: str, value: str) -> None:
        for index, (name, _) in enumerate(self.params):
            if name == key:
                self.params[index] = (key, value)
                return
        self.params.append((key, value))


@dataclass
class ECHKey:
    path: Path
    created: datetime

    NAME = re.compile(r"^ech-(\d{14})\.pem$")

    @classmethod
    def from_path(cls, path: Path) -> Optional["ECHKey"]:
        match = cls.NAME.match(path.name)
        if match is None:
            return None
        created = datetime.strptime(match.group(1), "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc)
        return cls(path, created)

    def config_list(self) -> str:
        """The ECHConfigList (base64) of the ECHCONFIG PEM block of the file."""
        lines = self.path.read_text().splitlines()
        try:
            begin = lines.index("-----BEGIN ECHCONFIG-----")
            end = lines.index("-----END ECHCONFIG-----", begin)
        except ValueError:
            raise ValueError(f"no ECHCONFIG in {self.path}") from None
        config = "".join(line.strip() for line in lines[begin + 1:end])
        base64.b64decode(config, validate=True)
        return config


@dataclass
class ECHKeyStore:
    directory: Path
    public_name: str
    max_name_length: int = 40
    openssl: List[str] = field(default_factory=lambda: ["openssl"])
    keep: int = 2

    def keys(self) -> List[ECHKey]:
        """The keys, newest first."""
        keys = [key for key in (ECHKey.from_path(path) for path in self.directory.iterdir()) if key is not None]
        return sorted(keys, key=lambda key: key.path.name, reverse=True)

    def generate(self, now: datetime) -> ECHKey:
        path = self.directory / f"ech-{now.astimezone(timezone.utc):%Y%m%d%H%M%S}.pem"
        if path.exists():
            raise FileExistsError(path)
        temporary = path.with_name(path.name + ".tmp")
        old_umask = os.umask(0o077)
        try:
            subprocess.run(
                [*self.openssl, "ech", "-public_name", self.public_name, "-max_name_len", str(self.max_name_length), "-out", str(temporary)],
                check=True,
            )
        finally:
            os.umask(old_umask)
        try:
            ECHKey(temporary, now).config_list()  # nginx must never load an invalid file
        except ValueError:
            temporary.unlink()
            raise
        temporary.rename(path)
        key = ECHKey.from_path(path)
        assert key is not None
        return key

    def prune(self) -> List[ECHKey]:
        """Removes all but the newest `keep` keys and returns them."""
        removed = self.keys()[self.keep:]
        for key in removed:
            key.path.unlink()
        return removed


@dataclass
class ECHRotator:
    store: ECHKeyStore
    dns: CloudflareDNS
    names: List[str]
    params: str
    ttl: int = 3600
    rotate_interval: timedelta = timedelta(days=7)
    publish_delay: timedelta = timedelta(minutes=10)

    def publish(self, config: str) -> bool:
        """Puts `config` into the HTTPS records of every name. Returns whether
        all of them have it."""
        complete = True
        for name in self.names:
            try:
                records = self.dns.records(name, "HTTPS")
                if not records:
                    params = SvcParams.parse(self.params)
                    params.set("ech", config)
                    self.dns.create(name, "HTTPS", self.ttl, data={"priority": 1, "target": ".", "value": params.format()})
                    log(f"created the HTTPS record of {name}")
                for record in records:
                    if int(record.data.get("priority", 0)) == 0:
                        continue  # AliasMode has no SvcParams
                    params = SvcParams.parse(str(record.data.get("value", "")))
                    if params.get("ech") == config:
                        continue
                    params.set("ech", config)
                    self.dns.update(record, data={"priority": record.data["priority"], "target": record.data.get("target", "."), "value": params.format()})
                    log(f"updated the HTTPS record of {name}")
            except (CloudflareError, OSError, ValueError) as error:
                log(f"failed to publish the ECH key for {name}: {error}")
                complete = False
        return complete

    def check(self, now: datetime) -> None:
        keys = self.store.keys()
        if not keys:
            key = self.store.generate(now)
            log(f"generated {key.path.name}")
            return
        newest = keys[0]
        age = now - newest.created
        if age < self.publish_delay:
            return
        if not self.publish(newest.config_list()):
            return
        if age >= self.rotate_interval:
            self.generate(now)

    def rotate(self, now: datetime) -> None:
        """Generates a new key now, after making sure that the newest key is
        published (it is kept; the older one is removed)."""
        keys = self.store.keys()
        if keys:
            if now - keys[0].created < self.publish_delay:
                raise ValueError(f"{keys[0].path.name} is not published yet; rotate after ECH_PUBLISH_DELAY")
            if not self.publish(keys[0].config_list()):
                raise ValueError(f"{keys[0].path.name} could not be published")
        self.generate(now)

    def generate(self, now: datetime) -> None:
        key = self.store.generate(now)
        log(f"generated {key.path.name}")
        for old in self.store.prune():
            log(f"removed {old.path.name}")

    def records(self) -> List[str]:
        keys = self.store.keys()
        if not keys:
            return []
        params = SvcParams.parse(self.params)
        params.set("ech", keys[0].config_list())
        return [f"{name.rstrip('.')}. HTTPS 1 . {params.format()}" for name in self.names]


def log(message: str) -> None:
    print(f"ech: {message}", file=sys.stderr, flush=True)


def seconds(name: str, default: int) -> timedelta:
    return timedelta(seconds=int(os.environ.get(name, str(default))))


def main(arguments: List[str]) -> int:
    command = arguments[0] if arguments else "run"
    store = ECHKeyStore(
        directory=Path(os.environ.get("ECH_DIRECTORY", "/var/lib/ech")),
        public_name=os.environ.get("ECH_PUBLIC_NAME", "ech.nerc1.dev"),
        max_name_length=int(os.environ.get("ECH_MAX_NAME_LENGTH", "40")),
        openssl=os.environ.get("ECH_OPENSSL", "openssl").split(),
    )
    rotator = ECHRotator(
        store=store,
        dns=CloudflareDNS(os.environ.get("CLOUDFLARE_API_TOKEN", "")),
        names=os.environ.get("ECH_HTTPS_NAMES", "").split(),
        params=os.environ.get("ECH_HTTPS_PARAMS", 'alpn="h3,h2"'),
        ttl=int(os.environ.get("ECH_HTTPS_TTL", "3600")),
        rotate_interval=seconds("ECH_ROTATE_INTERVAL", 7 * 86400),
        publish_delay=seconds("ECH_PUBLISH_DELAY", 600),
    )
    check_interval = seconds("ECH_CHECK_INTERVAL", 3600)
    if command == "print":
        print("\n".join(rotator.records()))
        return 0
    if command == "rotate":
        try:
            rotator.rotate(datetime.now(timezone.utc))
        except (CloudflareError, OSError, ValueError, subprocess.CalledProcessError) as error:
            log(f"not rotated: {error}")
            return 1
        return 0
    if command not in ("run", "check"):
        print(f"Usage: {sys.argv[0]} [run|check|rotate|print]", file=sys.stderr)
        return 2
    if not rotator.dns.token:
        log("CLOUDFLARE_API_TOKEN is required")
        return 1
    while True:
        try:
            rotator.check(datetime.now(timezone.utc))
        except Exception as error:  # the service keeps running; the next pass retries
            log(f"check failed: {error!r}")
            if command == "check":
                return 1
        if command == "check":
            return 0
        time.sleep(check_interval.total_seconds())


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
