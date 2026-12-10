# Max Tune standalone Apple decryptor

This repository is the optional Apple Music decryption satellite for
[Max Tune](https://github.com/Aliyyan007/max-tune). It is not the web app and
it does not search, queue or download music by itself. It runs one protected
decryption node that the main system's workers can lease when processing Apple
Music jobs.

Once healthy, it joins the fleet automatically through the main app's
`/api/fleet` control plane. Workers discover it, verify its pinned TLS
certificate, authenticate with the shared fleet secret, and lease its decryption
capacity atomically. No Redis or provider credentials need to be copied here.

## Files

| File | Purpose |
|---|---|
| `setup.sh` | Debian/GCP provisioning: Docker, upstream wrapper, localhost-only container, TLS material, authenticated sidecar, systemd |
| `register.mjs` | authenticated reverse proxy + fleet registration heartbeat |
| `.env.example` | full environment contract |

The wrapper binary is downloaded from upstream on the server. The Apple login
state lives in `rootfs/data` and must never be committed.

## Architecture

```text
worker ── HTTPS + Bearer + pinned certificate ──> public proxy :12340
                                                     │
                                                     ▼
                                             raw wrapper 127.0.0.1:12341
```

The upstream wrapper itself is unauthenticated. The sidecar is therefore the
security boundary. `setup.sh` intentionally does **not** expose the raw wrapper
to the network. The public proxy:

- requires `Authorization: Bearer <32-byte shared secret>`;
- terminates HTTPS using a self-signed certificate;
- registers the certificate SHA-256 fingerprint through authenticated
  `/api/fleet` registration;
- lets workers pin that exact certificate, so encryption works even on an
  ephemeral GCP IP without buying a domain;
- reports conservative capacity (`WRAPPER_MAX_CONCURRENCY=1` by default).

A shared secret alone would not be enough protection; the proxy and TLS pinning
are the enforcement mechanism. Source-IP firewall rules are still recommended
as defense in depth.

## GCP always-free deployment

1. Create an `e2-micro` Debian 12/13 VM in `us-central1`, `us-west1`, or
   `us-east1` with a 30 GB standard disk.
2. Copy/clone this folder onto the VM.
3. Run:

   ```bash
   sudo bash setup.sh
   ```

4. Edit `/opt/maxtune-decryptor/.env`:

   ```bash
   sudo nano /opt/maxtune-decryptor/.env
   ```

   Set:

   - `MAXTUNE_MAIN_URL=https://your-main-app.example`
   - `FLEET_SHARED_KEY=<exact same 64-hex secret as the main app>`

   `setup.sh` generates a strong random local value as a convenience. Either
   copy that value into the main app, or replace it with the main app's already
   configured fleet secret. Then restart:

   ```bash
   sudo systemctl restart maxtune-decryptor
   ```

5. Complete the one-time Apple login:

   ```bash
   sudo docker stop maxtune-apple-wrapper
   sudo docker run --rm -it \
     -v /opt/maxtune-decryptor/rootfs/data:/app/rootfs/data \
     maxtune-apple-wrapper \
     ./wrapper -L "your-appleid@email.com:password" -H 0.0.0.0
   sudo docker start maxtune-apple-wrapper
   ```

6. Verify protection and health:

   ```bash
   curl http://127.0.0.1:12341/status       # raw internal wrapper; regions non-empty
   curl -ik https://127.0.0.1:12340/status  # public proxy path; should be 401 without bearer
   sudo journalctl -u maxtune-decryptor -f  # registration heartbeats
   ```

   External access uses HTTPS on port 12340. With `WRAPPER_PUBLIC_URL=auto:gcp`
   the sidecar re-registers the VM's current external IP automatically.

7. Firewall `tcp:12340` to expected client networks where practical. TLS +
   Bearer protects the API, but network restriction is still valuable.

## Capacity

A GCP e2-micro/free small VM should initially be treated as **1 concurrent
heavy decryption job**. It may answer many lightweight `/status`/probe requests,
but decryption is CPU/session-heavy. This does not reduce the worker's normal
`WORKER_CONCURRENCY=3`; additional Apple jobs simply wait in the queue until a
decryptor slot is free. Increase wrapper concurrency only after measuring CPU,
memory, failure rate and Apple session stability on a stronger VM.

## Fleet behavior

- Registration entries go stale after about 120 seconds without heartbeat.
- Workers prefer idle decryptors and atomically lease decryption slots in Redis.
- Leases renew during long decrypts, release after completion/failure, and
  expire automatically after crashes.
- A worker never deliberately falls back to an already leased wrapper. If every
  eligible decryptor is busy, the job is deferred as capacity backpressure.
- Scale Apple throughput by adding decryptor VMs/accounts and raising the Apple
  lane cap deliberately — not merely by adding workers.

