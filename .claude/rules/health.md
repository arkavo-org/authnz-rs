---
paths:
  - "src/health.rs"
---

# Health check

## health.rs: `/health` probes the session store (0.69.1)

- `GET`/`HEAD /health` is 200 `ok` only while the ephemeral store takes a
  write and reads it back (`authnz:eph:health:probe-<random>`, one key per
  process so a deploy's overlapping processes never read each other's
  value; a fresh random value, 30 s TTL); otherwise 503 `session store unavailable`. Every sign-in
  starts by writing its ceremony there, so a store refusing writes (a full
  disk under Redis, say) fails them all, while a `/health` that only
  answered "ok" stayed 200.
- **One probe per `PROBE_INTERVAL_SECONDS` (5 s) per process**, whatever
  the request rate; the others read its result, and concurrent requests
  wait for the one probe in flight (at most `PROBE_DEADLINE`, 2 s). So the
  route holds one short-lived key and needs no per-peer limit. Keep it that
  way: never a probe per request.
- A failure is logged at error level when the answer turns bad, and at info
  when it recovers, never once per probe.
- The probe uses only `SET … EX` and `GET` under the existing
  `authnz:eph:` prefix. A Redis ACL that lists key patterns must allow
  `authnz:eph:health:*`, or `/health` stays 503.
