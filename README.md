# PhantomHEN — PS4 firmware 14.04

> PlayStation 4 firmware **14.04** jailbreak host — WebKit RCE + APM kernel r/w chain.

**Primary target:** 14.04  
**Fallback:** 14.02 (offsets + `hen1402_184.bin`)

---

## What this is

The PhantomHEN web host. Load `index.html` on the PS4 browser, run the chain, and the APM
kernel lane (the proven 14.04 / `/dev/apm` path) opens the read/write primitive, patches the
kernel, and relaunches the HEN payload.

The engine is `apm-g.js` only. There is one stage: `stage=run`. No alternate kernel lane ships here.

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
keyed URL and writes the on-console log to `akatsuki_ag_log.txt` via `/ag_log`.

Windows: run `START_HEN_1404.bat` (defaults to port 8000).

Optional Cloudflare tunnel:

```bash
set CF_TUNNEL=https://your-tunnel.trycloudflare.com
python server.py 8000
```

### GitHub Pages

Serve the folder statically. Both `hen1404.bin` and `hen1402_184.bin`, plus `patchset.bin` and
`probe.bin`, must be reachable next to the HTML/JS.

---

## Files

| File | Purpose |
|---|---|
| `index.html` | Landing page (PhantomHEN gate overlay) |
| `launch.html` / `launch.js` | Execution + log page; imports `jb-g.js` |
| `jb-g.js` | WebKit primitive setup and kernel-stage dispatch |
| `apm-g.js` | APM kernel lane — read/write primitive, patch, HEN relaunch |
| `core.js` | WebKit exploit primitives |
| `mem.js` / `int64.js` | Memory helpers and 64-bit math |
| `ps4_offsets.js` | Firmware offset tables (14.04 block present) |
| `patchset.bin` | Kernel patch blob (641 bytes) |
| `probe.bin` | 24-byte preflight probe |
| `hen1404.bin` | HEN payload for 14.04 (293,532 bytes) |
| `hen1402_184.bin` | HEN payload for 14.02 / fallback |
| `server.py` | Keyed local HTTP host + `/ag_log` sink |
| `matrix.js` | Landing-page canvas effect |
| `style.css` | Landing-page styles |

---

## Credits

- APM kernel lane — well0nez  
- Kernel offset research — yxbxO  
- 14.04 port & PhantomHEN — iDntUseModz  

For research on hardware you own.
