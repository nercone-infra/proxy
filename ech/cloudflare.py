"""A minimal client of the Cloudflare DNS records API (standard library only).

    https://developers.cloudflare.com/api/resources/dns/subresources/records/

The token needs Zone:DNS:Edit (and Zone:Read to find zones by name) for
every zone it manages. The same file is used by the proxy (ECH) and the mail
server (DKIM); keep the copies identical.
"""

import json
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


class CloudflareError(Exception):
    pass


@dataclass
class DNSRecord:
    """A DNS record as the API returns it. `data` holds the structured fields
    of types such as HTTPS (priority, target, value); `content` the rest."""

    id: str
    zone_id: str
    name: str
    type: str
    content: str
    ttl: int
    data: Dict[str, Any] = field(default_factory=dict)
    comment: Optional[str] = None


@dataclass
class CloudflareDNS:
    token: str
    endpoint: str = "https://api.cloudflare.com/client/v4"
    timeout: float = 30.0
    # Zone name -> ID, or None for a name that is not a zone.
    _zones: Dict[str, Optional[str]] = field(default_factory=dict, repr=False)

    # JSON values of the API are untyped.
    def request(self, method: str, path: str, query: Optional[Dict[str, str]] = None, body: Optional[Dict[str, Any]] = None) -> Any:
        url = self.endpoint + path
        if query:
            url += "?" + urllib.parse.urlencode(query)
        data = None if body is None else json.dumps(body).encode()
        request = urllib.request.Request(url, data=data, method=method)
        request.add_header("Authorization", "Bearer " + self.token)
        request.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                reply = json.load(response)
        except urllib.error.HTTPError as error:
            try:
                reply = json.load(error)
            except ValueError:
                raise CloudflareError(f"{method} {path}: HTTP {error.code}") from error
        if not reply.get("success"):
            raise CloudflareError(f"{method} {path}: {reply.get('errors')}")
        return reply.get("result")

    def zone_id(self, name: str) -> str:
        """The ID of the zone that contains `name` (the longest matching zone)."""
        labels = name.rstrip(".").lower().split(".")
        for index in range(len(labels) - 1):
            candidate = ".".join(labels[index:])
            if candidate not in self._zones:
                zones = self.request("GET", "/zones", {"name": candidate})
                self._zones[candidate] = zones[0]["id"] if zones else None
            zone_id = self._zones[candidate]
            if zone_id is not None:
                return zone_id
        raise CloudflareError(f"no zone for {name}")

    def records(self, name: str, type: str) -> List[DNSRecord]:
        zone_id = self.zone_id(name)
        result = self.request("GET", f"/zones/{zone_id}/dns_records", {"name": name.rstrip(".").lower(), "type": type, "per_page": "100"})
        return [
            DNSRecord(
                id=item["id"],
                zone_id=zone_id,
                name=item["name"],
                type=item["type"],
                content=item.get("content", ""),
                ttl=item.get("ttl", 1),
                data=item.get("data") or {},
                comment=item.get("comment"),
            )
            for item in result
        ]

    def create(self, name: str, type: str, ttl: int, content: Optional[str] = None, data: Optional[Dict[str, Any]] = None, comment: Optional[str] = None) -> None:
        body: Dict[str, Any] = {"name": name.rstrip(".").lower(), "type": type, "ttl": ttl}
        if content is not None:
            body["content"] = content
        if data is not None:
            body["data"] = data
        if comment is not None:
            body["comment"] = comment
        self.request("POST", f"/zones/{self.zone_id(name)}/dns_records", body=body)

    def update(self, record: DNSRecord, content: Optional[str] = None, data: Optional[Dict[str, Any]] = None) -> None:
        body: Dict[str, Any] = {}
        if content is not None:
            body["content"] = content
        if data is not None:
            body["data"] = data
        self.request("PATCH", f"/zones/{record.zone_id}/dns_records/{record.id}", body=body)

    def delete(self, record: DNSRecord) -> None:
        self.request("DELETE", f"/zones/{record.zone_id}/dns_records/{record.id}")
