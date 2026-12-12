# PhantomHEN — PS4 firmware 14.04

> PlayStation 4 firmware **14.04** jailbreak host — WebKit RCE + pipe/kqueue kernel r/w chain.

**Primary target:** 14.04
**Fallback:** 14.02 (offsets + `hen1402_184.bin`)

---

## What this is

The PhantomHEN web host. Load `index.html` on the PS4 browser, run the chain, and the pipe/kqueue
kernel lane opens the read/write primitive, patches the kernel, and injects the payload (HEN or
GoldHEN).

The kernel engine is `kern-g.js`. `/dev/apm` is gone — the free comes from a `pipe(42)` seed plus
`kqueue`/`kevent`, with an IPv6 RTHDR spray. `/dev/dipsw` is an optional fallback that the pipe
seed does not need. There is one stage: `stage=run`.

The chain touches the kernel on purpose: the WebKit primitive gives a userland read/write proof,
then `kern-g.js` converts it into kernel read/write, applies the 14.04 patchset, and starts the
payload thread.

---

## Supported firmware

| Firmware | Support |
|---|---|
| **14.04** | primary — 14.04 offset table, `hen1404.bin` |
| 14.02 | fallback — `hen1402_184.bin` |

The UA string (`PlayStation 4/14.04`) picks the offset block, the bootstrap, and the payload
automatically in `ps4_offsets.js`.

---

## Usage

### Self-host

Python 3.10+:

```bash
python server.py 8000
```

Open the printed URL on the PS4 browser (FW 14.04). The server issues a session cookie for a
keyed URL and appends every line to `phantomhen_live.log` via `/ag_log`.

Windows: run `START_HEN_1404.bat` (defaults to port 8000).

### Payload selection

- default → `hen1404.bin` (PhantomHEN 14.04 HEN)
- `?payload=goldhen` → `goldhen.bin` (GoldHEN, 298,776 bytes)

The choice is forwarded by `launch.js` and honored by `kern-g.js` at preflight.

### Live logger

`logger.js` captures stage output, console lines, uncaught errors and rejected promises, batches
them, and POSTs to `/ag_log`. Open `live.html` (or the `[ LIVE LOG ]` link) to tail
`phantomhen_live.log` in real time. The host must be running; on static GitHub Pages the POST
simply 404s and the on-page console still works.

### GitHub Pages

Serve the folder statically. `hen1404.bin`, `hen1402_184.bin`, `goldhen.bin`, `patchset.bin` and
`probe.bin` must be reachable next to the HTML/JS.

---

## Files

| File | Purpose |
|---|---|
| `index.html` | Landing page (PhantomHEN gate overlay) |
| `launch.html` / `launch.js` | Execution + log page; imports `jb-g.js` |
| `live.html` | Live log viewer — tails `/ag_log` |
| `logger.js` | Log capture + batched POST to `/ag_log` |
| `jb-g.js` | WebKit primitive, userland r/w proof, kernel-stage dispatch |
| `kern-g.js` | pipe/kqueue kernel lane — kernel r/w, patch, payload injection |
| `core.js` | WebKit exploit primitives |
| `mem.js` / `int64.js` | Memory helpers and 64-bit math |
| `ps4_offsets.js` | Firmware offset tables (14.04 block present) |
| `patchset.bin` | Kernel patch blob (641 bytes) |
| `probe.bin` | 24-byte preflight probe |
| `hen1404.bin` | HEN payload for 14.04 (293,532 bytes) |
| `hen1402_184.bin` | HEN payload for 14.02 / fallback |
| `goldhen.bin` | GoldHEN payload (298,776 bytes) |
| `server.py` | Keyed local HTTP host + `/ag_log` sink (`phantomhen_live.log`) |
| `matrix.js` | Landing-page canvas effect |
| `style.css` | Landing-page styles |

---

## Credits

- WebKit substrate — raw13g, jordyidk (slopkit)
- pipe/kqueue kernel lane — glycerin lineage
- Kernel offset research — yxbxO
- 14.04 port & PhantomHEN — iDntUseModz

For research on hardware you own.
