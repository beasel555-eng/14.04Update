(function () {
  "use strict";

  const COUNTDOWN_SEC = 0;
  let DEST = "launch.html?v=phantomhen-1404&log=1&stage=run&lane=pipe&mode=kpstep";

  // ?lab=1 opens the self-diagnosing route lab instead of a live run.
  // ?route=dev&dev=/dev/x&filt=read pins a winning route for the real run.
  const qs = new URLSearchParams(location.search);
  const labMode = !!qs.get("lab");
  if (labMode) DEST = DEST.replace("stage=run", "stage=lab");
  const dceMode = !!qs.get("dce");
  if (dceMode) DEST = DEST.replace("stage=run", "stage=dceprobe");
  ["route", "dev", "filt"].forEach(function (k) {
    const vv = qs.get(k);
    if (vv) DEST += "&" + k + "=" + encodeURIComponent(vv);
  });
  // ?payload=goldhen loads GoldHEN instead of the PhantomHEN HEN bin.
  const payload = qs.get("payload");
  if (payload) DEST += "&payload=" + encodeURIComponent(payload);
  // The PS4 browser caches HTML hard. Stamp the jump so the run page, and every
  // module it pulls, is a fresh URL on each launch.
  DEST += "&cb=" + Date.now();

  const countEl = document.getElementById("count");
  const content = document.querySelector(".content");
  // Console detection. ?ps4=1 is the manual override for the media-player /
  // MKV delivery path, where the UA can arrive stripped of the PlayStation tag.
  const isPS4 =
    /PlayStation/i.test(navigator.userAgent || "") || !!qs.get("ps4");

  const btn = document.createElement("button");
  btn.id = "startBtn";
  btn.textContent = "LAUNCH PHANTOMHEN";
  btn.style.display = "none";
  if (content) content.appendChild(btn);

  function go() {
    if (countEl) countEl.textContent = "[ PHANTOMHEN LAUNCHING ]";
    btn.disabled = true;
    location.href = DEST;
  }

  // The WebKit primitive is PlayStation-specific. A desktop browser can only
  // inspect the primitive, never inject HEN, so do not auto-run the chain
  // there and do not spam the live log with false failures.
  if (!isPS4) {
    btn.textContent = "PC DEBUG (primitive only)";
    btn.style.display = "";
    btn.addEventListener("click", function () {
      btn.disabled = true;
      location.href = DEST + "&fw=14.04&stop=primitive";
    });
    const here = location.origin + location.pathname + location.search;
    if (countEl) {
      countEl.textContent =
        "[ DESKTOP BROWSER — open this on the PS4: " + here + " ]";
    }
    return;
  }

  btn.style.display = "";
  btn.addEventListener("click", function () {
    go();
  });

  if (countEl) countEl.textContent =
    (labMode
      ? "Route lab ready. Probes devices on the console and prints a route table."
      : dceMode
        ? "DCE probe ready. Sweeps /dev/dce kevent filter ids (read-only)."
        : "PhantomHEN ready. 14.04 kernel exploit loaded. Launching...");

  // On the console, navigate on its own — the PS4 browser often swallows a
  // tap on a styled button. A manual tap still wins if it comes first.
  let secs = COUNTDOWN_SEC > 0 ? COUNTDOWN_SEC : 1;
  function tick() {
    if (btn.disabled) return;
    if (secs > 0) {
      if (countEl) countEl.textContent = "[ LAUNCHING IN " + secs + " ]";
      secs--;
      setTimeout(tick, 1000);
    } else {
      go();
    }
  }
  tick();
})();
