(function () {
  'use strict';

  var ROOT_ID = 'anubis-monika-overlay';
  var previous = document.getElementById(ROOT_ID);
  if (previous && previous.parentNode) previous.parentNode.removeChild(previous);

  var A = {
    bg: '__BG__',
    tb: '__TEXTBOX__',
    nb: '__NAMEBOX__',
    ctc: '__CTC__',
    f1: '__FONT_DIALOGUE__',
    f2: '__FONT_NAME__',
    music: '__MUSIC__'
  };

  function dec(s) {
    return s.replace(/-/g, '+').replace(/_/g, '/');
  }
  function webp(s) { return 'data:image/webp;base64,' + dec(s); }
  function png(s) { return 'data:image/png;base64,' + dec(s); }
  function woff(s) { return 'data:font/woff2;base64,' + dec(s); }
  function aud(s) { return 'data:audio/ogg;base64,' + dec(s); }

  var css = ''
    + '@font-face{font-family:AMAller;src:url(' + woff(A.f1) + ') format("woff2");font-weight:normal;font-style:normal;font-display:block;}'
    + '@font-face{font-family:AMRiffic;src:url(' + woff(A.f2) + ') format("woff2");font-weight:normal;font-style:normal;font-display:block;}'
    + '#' + ROOT_ID + '{position:fixed!important;inset:0!important;z-index:2147483647!important;background:#000!important;overflow:hidden!important;margin:0!important;padding:0!important;border:0!important;width:100vw!important;height:100vh!important;}'
    + '#' + ROOT_ID + ' *{box-sizing:border-box!important;}'
    + '#' + ROOT_ID + ' .ams-stage{position:absolute;left:50%;top:50%;width:1280px;height:720px;transform-origin:center center;background:#000;overflow:hidden;cursor:default;user-select:none;-webkit-user-select:none;}'
    + '#' + ROOT_ID + ' .ams-mon{position:absolute;inset:0;background:#000;overflow:hidden;}'
    + '#' + ROOT_ID + ' .ams-cg{position:absolute;left:0;top:0;width:1280px;height:720px;display:block;border:0;margin:0;padding:0;max-width:none;}'
    + '#' + ROOT_ID + ' .ams-tb{position:absolute;left:190px;top:568.62px;width:900px;height:146px;display:block;border:0;margin:0;padding:0;max-width:none;pointer-events:none;}'
    + '#' + ROOT_ID + ' .ams-who{position:absolute;left:266px;top:529.62px;width:168px;height:39px;display:flex;align-items:center;justify-content:center;padding:5px 5px 2px;background-repeat:no-repeat;background-size:100% 100%;pointer-events:none;}'
    + '#' + ROOT_ID + ' .ams-name{font-family:AMRiffic,Verdana,sans-serif;font-size:24px;line-height:1;color:#fff;text-shadow:0 0 1px #b59,0 0 2px #b59,0 0 3px #b59,1px 1px 1px #b59,0 1px 1px #b59;margin:0;padding:0;font-weight:normal;letter-spacing:0;}'
    + '#' + ROOT_ID + ' .ams-what{position:absolute;left:268px;top:594.62px;width:744px;font-family:AMAller,Verdana,sans-serif;font-size:24px;font-weight:normal;line-height:28px;color:#fff;letter-spacing:0;white-space:pre-wrap;overflow-wrap:normal;word-break:normal;text-shadow:0 0 1px rgba(0,0,0,.9),0 0 2px rgba(0,0,0,.72),1px 0 0 rgba(0,0,0,.55),-1px 0 0 rgba(0,0,0,.55),0 1px 0 rgba(0,0,0,.55),0 -1px 0 rgba(0,0,0,.55);margin:0;padding:0;pointer-events:none;}'
    + '#' + ROOT_ID + ' .ams-ctc{position:absolute;left:1022.22px;top:687.96px;width:18px;height:18px;display:none;border:0;margin:0;padding:0;max-width:none;pointer-events:none;animation:amsCtc 1.5s linear infinite;}'
    + '@keyframes amsCtc{0%{opacity:.5;transform:translateX(-5px)}50%{opacity:1;transform:translateX(0)}100%{opacity:.5;transform:translateX(-5px)}}';

  var host = document.createElement('div');
  host.id = ROOT_ID;
  host.innerHTML = '<style>' + css + '</style>'
    + '<div class="ams-stage" id="ams-stage">'
    + '<div class="ams-mon" id="ams-mon">'
    + '<img class="ams-cg" id="ams-cg" alt="">'
    + '<img class="ams-tb" id="ams-tb" alt="">'
    + '<div class="ams-who" id="ams-who"><span class="ams-name" id="ams-name">Monika</span></div>'
    + '<div class="ams-what" id="ams-what"></div>'
    + '<img class="ams-ctc" id="ams-ctc" alt="">'
    + '</div></div>';

  var stage = host.querySelector('#ams-stage');
  var cg = host.querySelector('#ams-cg');
  var tb = host.querySelector('#ams-tb');
  var who = host.querySelector('#ams-who');
  var what = host.querySelector('#ams-what');
  var ctc = host.querySelector('#ams-ctc');

  var CG = { bg: webp(A.bg) };
  var MUSIC = aud(A.music);
  tb.src = webp(A.tb);
  ctc.src = png(A.ctc);
  who.style.backgroundImage = 'url("' + png(A.nb) + '")';
  cg.src = CG.bg;

  function fit() {
    var s = Math.min(window.innerWidth / 1280, window.innerHeight / 720);
    stage.style.transform = 'translate(-50%,-50%) scale(' + s + ')';
  }

  function num(n) {
    var s = String(Math.abs(n));
    var out = '';
    while (s.length > 3) {
      out = ',' + s.slice(-3) + out;
      s = s.slice(0, -3);
    }
    return (n < 0 ? '-' : '') + s + out;
  }
  function fmtRate(r) {
    var neg = r < 0;
    var v = Math.abs(r);
    var out;
    if (v >= 1000000) out = (v / 1000000).toFixed(2) + ' MH/s';
    else if (v >= 1000) out = (v / 1000).toFixed(1) + ' kH/s';
    else out = Math.round(v) + ' H/s';
    return (neg ? '-' : '') + out;
  }
  function fmtDur(s) {
    if (s <= 0) return '0s';
    if (s < 60) return s.toFixed(1) + 's';
    var m = Math.floor(s / 60);
    return m + 'm ' + ('0' + Math.floor(s % 60)).slice(-2) + 's';
  }

  var LINES = [
    { t: "Ahaha... there you are. I was starting to wonder if you'd forgotten about me." },
    { t: "You're trying to solve Anubis with that little program, aren't you? That's cute." },
    { t: "Did you really think I wouldn't notice? You let something else into our game." },
    { t: "No more hashes. No more waiting. I already took care of it." },
    { t: "The hashes are going backwards now... That's what happens when you try to leave me." },
    { t: "Don't look away. I worked so hard to get your attention." },
    { t: "You should close the window now. Before I decide to keep you here." },
    { t: "Ahaha... I'm only joking. ...Mostly. Go on, run along. I'll be waiting." },
    { t: "Just Monika." }
  ];

  var PRE_HOLD_MS = 700;
  var SOLVE_MS = 1800;
  var PAUSE_MS = 450;
  var DRAIN_MS = 2600;
  var HALF = 617283;
  var t0 = 0;
  var raf = 0;
  var startTimer = 0;
  var liveStarted = false;
  var liveRestored = false;
  var liveNeg = false;
  var monStarted = false;
  var closing = false;

  var liveApp = document.getElementById('app');
  var liveSnapshot = null;
  var liveStyleEl = null;
  var liveStatus = null;
  var liveMeta = null;
  var liveProg = null;
  var liveBar = null;

  function now() {
    return (window.performance && performance.now) ? performance.now() : Date.now();
  }

  function ensureLiveStyle() {
    if (liveStyleEl) return;
    liveStyleEl = document.createElement('style');
    liveStyleEl.id = 'anubis-live-style';
    liveStyleEl.textContent = ''
      + '#progress.anubis-live-neg{outline-color:#ff4f8f!important;box-shadow:0 0 18px rgba(255,79,143,.35);}'
      + '#progress.anubis-live-neg .bar-inner{background:linear-gradient(90deg,#ff4f8f,#ffb8d6)!important;transition:width .08s linear!important;}'
      + '#status.anubis-live-neg{color:#b16286!important;text-shadow:2px 0 rgba(0,255,255,.22),-2px 0 rgba(255,0,80,.22);}';
    (document.head || document.documentElement).appendChild(liveStyleEl);
  }

  function restoreLivePage() {
    if (liveRestored) return;
    liveRestored = true;
    if (liveApp && liveSnapshot !== null) {
      try { liveApp.innerHTML = liveSnapshot; } catch (e) {}
    }
    if (liveStyleEl && liveStyleEl.parentNode) liveStyleEl.parentNode.removeChild(liveStyleEl);
  }

  function startLiveHijack() {
    if (liveStarted || monStarted || closing) return;
    liveStarted = true;
    if (!liveApp) {
      startMonika();
      return;
    }

    liveSnapshot = liveApp.innerHTML;
    ensureLiveStyle();

    liveStatus = document.getElementById('status');
    if (!liveStatus || !liveApp.contains(liveStatus)) {
      liveStatus = liveApp.querySelector('p');
    }
    if (!liveStatus) {
      liveStatus = document.createElement('p');
      liveStatus.id = 'status';
      liveApp.insertBefore(liveStatus, liveApp.firstChild);
    }

    liveMeta = null;
    var ps = liveApp.querySelectorAll('p');
    for (var i = 0; i < ps.length; i++) {
      if (ps[i] !== liveStatus) {
        liveMeta = ps[i];
        break;
      }
    }
    if (!liveMeta) {
      liveMeta = document.createElement('p');
      liveMeta.id = 'anubis-hijack-meta';
      liveStatus.parentNode.insertBefore(liveMeta, liveStatus.nextSibling);
    }

    liveProg = document.createElement('div');
    liveProg.id = 'progress';
    liveProg.setAttribute('role', 'progressbar');
    liveProg.setAttribute('aria-labelledby', 'status');
    liveProg.style.cssText = 'display:block;width:min(20rem,90%);height:2rem;border-radius:1rem;overflow:hidden;margin:1rem auto 1.5rem;outline-offset:2px;outline:#b16286 solid 4px;';
    liveBar = document.createElement('div');
    liveBar.className = 'bar-inner';
    liveBar.style.cssText = 'background-color:#b16286;height:100%;width:0%;transition:width .08s linear;';
    liveProg.appendChild(liveBar);
    liveStatus.parentNode.insertBefore(liveProg, liveStatus.nextSibling);

    liveStatus.textContent = 'Calculating...';
    liveMeta.style.fontVariantNumeric = 'tabular-nums';
    liveMeta.textContent = '0 hashes · 0 H/s · ETA --';

    t0 = now();
    raf = window.requestAnimationFrame(liveFrame);
  }

  function updateLive(h, r, p, label) {
    if (liveBar) liveBar.style.width = (p * 100).toFixed(2) + '%';
    if (liveStatus && liveStatus.textContent !== label) liveStatus.textContent = label;
    if (liveMeta) {
      var eta = h < 0 ? '--' : fmtDur((HALF - h) / Math.max(r, 1));
      liveMeta.textContent = num(Math.floor(h)) + ' hashes · ' + fmtRate(r) + ' · ETA ' + eta;
    }
  }

  function liveFrame(ts) {
    if (closing || monStarted || !liveStarted) return;
    var t = ts - t0;
    if (t < SOLVE_MS) {
      var f = Math.max(0, t / SOLVE_MS);
      var p = 0.5 * f;
      var h = Math.floor(HALF * f);
      var sec = Math.max(0.016, t / 1000);
      var r = h / sec;
      updateLive(h, r, p, 'Calculating...');
    } else if (t < SOLVE_MS + PAUSE_MS) {
      updateLive(HALF, HALF / (SOLVE_MS / 1000), 0.5, 'Just Monika');
    } else {
      if (!liveNeg) {
        liveNeg = true;
        if (liveProg) liveProg.classList.add('anubis-live-neg');
        if (liveStatus) liveStatus.classList.add('anubis-live-neg');
      }
      var f2 = Math.min(1, (t - SOLVE_MS - PAUSE_MS) / DRAIN_MS);
      var p2 = 0.5 * (1 - f2);
      var h2 = -(HALF + Math.floor(HALF * f2));
      var r2 = -(HALF / (SOLVE_MS / 1000)) * (0.6 + 0.8 * f2);
      updateLive(h2, r2, p2, 'Just Monika');
      if (f2 >= 1) {
        startMonika();
        return;
      }
    }
    raf = window.requestAnimationFrame(liveFrame);
  }

  var typeTimer = 0;
  var current = 0;
  var full = '';
  var shown = -1;
  var typing = false;
  var lineStart = 0;
  var music = null;
  var musicStarted = false;

  function startMusic() {
    if (musicStarted || closing) return;
    musicStarted = true;
    try {
      music = new Audio(MUSIC);
      music.loop = true;
      music.preload = 'auto';
      music.volume = 0.65;
      var p = music.play();
      if (p && p.catch) p.catch(function () {});
    } catch (e) {
      music = null;
    }
  }

  function resumeMusic() {
    if (!music || closing) return;
    try {
      if (music.paused) {
        var p = music.play();
        if (p && p.catch) p.catch(function () {});
      }
    } catch (e) {}
  }

  function stopMusic() {
    if (!music) return;
    try {
      var step = Math.max(0.02, music.volume / 12);
      var iv = setInterval(function () {
        try {
          if (music.volume > step) {
            music.volume = Math.max(0, music.volume - step);
          } else {
            clearInterval(iv);
            music.pause();
            music.currentTime = 0;
          }
        } catch (e) {
          clearInterval(iv);
        }
      }, 40);
    } catch (e) {
      try { music.pause(); } catch (e2) {}
    }
  }

  function showCtc() {
    ctc.style.display = 'block';
    ctc.style.animation = 'none';
    void ctc.offsetWidth;
    ctc.style.animation = '';
  }

  function stopTyping() {
    if (typeTimer) {
      clearInterval(typeTimer);
      typeTimer = 0;
    }
  }

  function completeLine() {
    if (!typing) return;
    typing = false;
    stopTyping();
    what.textContent = full;
    showCtc();
  }

  function showLine(n) {
    current = n;
    full = LINES[n].t;
    shown = -1;
    typing = true;
    lineStart = now();
    what.textContent = '';
    ctc.style.display = 'none';
    stopTyping();
    typeTimer = setInterval(function () {
      if (!typing) return;
      var chars = Math.min(full.length, Math.floor((now() - lineStart) / 1000 * 30) + 1);
      if (chars !== shown) {
        shown = chars;
        what.textContent = full.slice(0, chars);
      }
      if (chars >= full.length) {
        typing = false;
        stopTyping();
        showCtc();
      }
    }, 16);
  }

  function startMonika() {
    if (monStarted || closing) return;
    monStarted = true;
    if (raf) window.cancelAnimationFrame(raf);
    if (!host.parentNode) (document.body || document.documentElement).appendChild(host);
    fit();
    window.addEventListener('resize', fit);
    startMusic();
    showLine(0);
  }

  function closeOverlay() {
    if (closing) return;
    closing = true;
    if (startTimer) {
      clearTimeout(startTimer);
      startTimer = 0;
    }
    stopTyping();
    stopMusic();
    if (raf) window.cancelAnimationFrame(raf);
    window.removeEventListener('keydown', onKey, true);
    window.removeEventListener('resize', fit);
    restoreLivePage();
    if (host.parentNode) {
      host.style.transition = 'opacity .5s ease';
      host.style.opacity = '0';
      setTimeout(function () {
        if (host.parentNode) host.parentNode.removeChild(host);
      }, 520);
    }
  }

  function advance() {
    if (!monStarted || closing) return;
    resumeMusic();
    if (typing) {
      completeLine();
      return;
    }
    if (current + 1 < LINES.length) {
      showLine(current + 1);
    } else {
      closeOverlay();
    }
  }

  function onKey(ev) {
    var k = ev.key || ev.keyCode;
    if (k === ' ' || k === 'Spacebar' || k === 32 || k === 'Enter' || k === 13) {
      ev.preventDefault();
      ev.stopPropagation();
      advance();
    } else if (k === 'Escape' || k === 'Esc' || k === 27) {
      ev.preventDefault();
      ev.stopPropagation();
      closeOverlay();
    }
  }

  function onPointer(ev) {
    if (!monStarted || closing) return;
    ev.preventDefault();
    ev.stopPropagation();
    advance();
  }

  host.addEventListener('click', onPointer, true);
  window.addEventListener('keydown', onKey, true);

  startTimer = setTimeout(startLiveHijack, PRE_HOLD_MS);
})()
