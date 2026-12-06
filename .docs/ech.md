# ECH key rotation

The `ech` service (`ech/ech.py`) owns the ECH keys in `data/ech`. nginx only loads the
newest two keys (`nginx/entrypoint.sh`, every 60 seconds); it never creates keys.

## Cycle

1. No key: a key is generated.
2. The newest key is `ECH_PUBLISH_DELAY` (10 minutes) old: nginx has loaded it, so the
   `ech` parameter of the HTTPS records of every name in `ECH_HTTPS_NAMES` is set to it.
   Other SvcParams (alpn, ipv4hint, ipv6hint) are kept. A name without an HTTPS
   record gets one with `ECH_HTTPS_PARAMS`.
3. The newest key is `ECH_ROTATE_INTERVAL` (7 days) old and published on every name:
   a new key is generated and all but the newest two keys are removed.

The state is only the key files and DNS; there is no state file. Restarting the service
at any point continues the cycle.

## Why

- **A key is removed only after its successor was published everywhere.** If publishing
  fails (API error, token), rotation stops instead of removing the key that DNS still
  points to. A removed key that clients still use is not fatal (the server sends retry
  configurations and the client retries with the public name `ech.nerc1.dev`), but costs
  a round trip.
- **The previous key stays for a whole interval** (7 days), far longer than the TTL of
  the records (at most 1 day), so clients with cached records still decrypt.
- **The record is published after nginx loaded the key**, never before: a client must
  not get a config the server cannot decrypt.
- **The key generation moved out of the nginx entrypoint** so that the nginx container
  has no API token and no second job.
- Considered: rotating by hand with `ech.sh rotate` (the previous design). Rejected
  because the DNS update was manual and forgotten keys stay forever.
- Considered: hourly rotation like Cloudflare. Not needed: the key protects only the
  inner ClientHello and the records' TTL is up to a day.

## Cloudflare

The token (`CLOUDFLARE_API_TOKEN`) needs Zone:Read and Zone:DNS:Edit for every zone of
`ECH_HTTPS_NAMES`. Cloudflare serves an HTTPS record next to a CNAME of the same name
(e.g. `pds.nercone.dev`), which plain DNS does not allow; the records are created anyway
because Cloudflare answers HTTPS queries with them.

`ech/cloudflare.py` is also used by the mail server (`dkim/cloudflare.py`); keep the
copies identical.
