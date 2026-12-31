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
    music: '__MUSIC__',
    introMusic: '__INTRO_MUSIC__',
    splash: '__SPLASH__'
  };

  function dec(s) {
    return s.replace(/-/g, '+').replace(/_/g, '/');
  }
  function webp(s) { return 'data:image/webp;base64,' + dec(s); }
  function png(s) { return 'data:image/png;base64,' + dec(s); }
  function woff(s) { return 'data:font/woff2;base64,' + dec(s); }
  function aud(s) { return 'data:audio/ogg;base64,' + dec(s); }

  function sha256(text) {
    function rr(x, n) { return (x >>> n) | (x << (32 - n)); }
    var K = [
      0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
      0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
      0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
      0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
      0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
      0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
      0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
      0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    ];
    var H = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    var bytes = [];
    for (var i = 0; i < text.length; i++) {
      var c = text.charCodeAt(i);
      if (c < 0x80) {
        bytes.push(c);
      } else if (c < 0x800) {
        bytes.push(0xc0 | (c >> 6), 0x80 | (c & 63));
      } else {
        bytes.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
      }
    }
    var bitLen = bytes.length * 8;
    bytes.push(0x80);
    while (bytes.length % 64 !== 56) bytes.push(0);
    var hi = Math.floor(bitLen / 0x100000000);
    var lo = bitLen >>> 0;
    bytes.push((hi >>> 24) & 255, (hi >>> 16) & 255, (hi >>> 8) & 255, hi & 255,
               (lo >>> 24) & 255, (lo >>> 16) & 255, (lo >>> 8) & 255, lo & 255);
    var w = new Array(64);
    for (var off = 0; off < bytes.length; off += 64) {
      for (var j = 0; j < 16; j++) {
        w[j] = ((bytes[off + j * 4] << 24) | (bytes[off + j * 4 + 1] << 16)
              | (bytes[off + j * 4 + 2] << 8) | bytes[off + j * 4 + 3]) | 0;
      }
      for (var j = 16; j < 64; j++) {
        var s0 = rr(w[j - 15], 7) ^ rr(w[j - 15], 18) ^ (w[j - 15] >>> 3);
        var s1 = rr(w[j - 2], 17) ^ rr(w[j - 2], 19) ^ (w[j - 2] >>> 10);
        w[j] = (w[j - 16] + s0 + w[j - 7] + s1) | 0;
      }
      var a = H[0], b = H[1], c = H[2], d = H[3];
      var e = H[4], f = H[5], g = H[6], h = H[7];
      for (var j = 0; j < 64; j++) {
        var S1 = rr(e, 6) ^ rr(e, 11) ^ rr(e, 25);
        var ch = (e & f) ^ ((~e) & g);
        var t1 = (h + S1 + ch + K[j] + w[j]) | 0;
        var S0 = rr(a, 2) ^ rr(a, 13) ^ rr(a, 22);
        var maj = (a & b) ^ (a & c) ^ (b & c);
        var t2 = (S0 + maj) | 0;
        h = g; g = f; f = e; e = (d + t1) | 0;
        d = c; c = b; b = a; a = (t1 + t2) | 0;
      }
      H[0] = (H[0] + a) | 0; H[1] = (H[1] + b) | 0;
      H[2] = (H[2] + c) | 0; H[3] = (H[3] + d) | 0;
      H[4] = (H[4] + e) | 0; H[5] = (H[5] + f) | 0;
      H[6] = (H[6] + g) | 0; H[7] = (H[7] + h) | 0;
    }
    var out = '';
    for (var j = 0; j < 8; j++) out += ('00000000' + (H[j] >>> 0).toString(16)).slice(-8);
    return out;
  }

  function challengePassInfo() {
    var el = document.getElementById('preact_info');
    if (!el) return null;
    var info;
    try { info = JSON.parse(el.textContent || el.innerText || ''); } catch (e) { return null; }
    if (!info || !info.challenge || !info.redir) return null;
    var redir = String(info.redir);
    var id = '';
    var nested = '';
    var passBase = '';
    try {
      var bp = document.getElementById('anubis_base_prefix');
      if (bp) {
        var prefix = JSON.parse(bp.textContent || bp.innerText || '""');
        if (typeof prefix === 'string') passBase = prefix.replace(/\/+$/, '');
      }
    } catch (e) {}
    try {
      var u = new URL(redir, window.location.href);
      id = u.searchParams.get('id') || '';
      nested = u.searchParams.get('redir') || '';
    } catch (e) {}
    if (!id) {
      var im = /[?&]id=([0-9a-fA-F-]{36})/.exec(redir);
      if (im) id = im[1];
    }
    if (!nested) {
      var rm = /[?&]redir=([^&#]*)/.exec(redir);
      if (rm) {
        try { nested = decodeURIComponent(rm[1]); } catch (e) { nested = rm[1]; }
      }
    }
    var target = '/';
    if (nested) {
      var at = nested.lastIndexOf('@');
      if (at >= 0) {
        var slash = nested.indexOf('/', at + 1);
        if (slash >= 0) {
          var candidate = nested.slice(slash);
          if (candidate.charAt(0) === '/' && candidate.indexOf('/.within.website/') !== 0) {
            target = candidate;
          }
        }
      }
    }
    return {
      id: id,
      result: sha256(String(info.challenge)),
      target: target,
      passBase: passBase,
      difficulty: Number(info.difficulty) || 0
    };
  }

  var passTimer = 0;
  function passRealChallenge() {
    if (passTimer) return;
    var info = challengePassInfo();
    if (!info || !info.id) return;
    var wait = 0;
    try {
      var ce = document.getElementById('anubis_challenge');
      if (ce) {
        var parsed = JSON.parse(ce.textContent || ce.innerText || '');
        var issued = Date.parse(((parsed || {}).challenge || {}).issuedAt || '');
        if (!isNaN(issued)) {
          wait = issued + info.difficulty * 80 - Date.now() + 150;
        }
      }
    } catch (e) {}
    if (wait < 0) wait = 0;
    passTimer = setTimeout(function () {
      var q = '?id=' + encodeURIComponent(info.id)
        + '&result=' + encodeURIComponent(info.result)
        + '&redir=' + encodeURIComponent(info.target);
      window.location.href = info.passBase + '/.within.website/x/cmd/anubis/api/pass-challenge' + q;
    }, wait);
  }

  var css = ''
    + '@font-face{font-family:AMAller;src:url(' + woff(A.f1) + ') format("woff2");font-weight:normal;font-style:normal;font-display:block;}'
    + '@font-face{font-family:AMRiffic;src:url(' + woff(A.f2) + ') format("woff2");font-weight:normal;font-style:normal;font-display:block;}'
    + '#' + ROOT_ID + '{position:fixed!important;inset:0!important;z-index:2147483647!important;background:#000!important;overflow:hidden!important;margin:0!important;padding:0!important;border:0!important;width:100vw!important;height:100vh!important;}'
    + '#' + ROOT_ID + ' *{box-sizing:border-box!important;}'
    + '#' + ROOT_ID + ' .ams-stage{position:absolute;left:50%;top:50%;width:1280px;height:720px;transform-origin:center center;background:#000;overflow:hidden;cursor:default;user-select:none;-webkit-user-select:none;}'
    + '#' + ROOT_ID + ' .ams-intro{position:absolute;left:0;top:0;width:1280px;height:720px;z-index:10;background:#fff;overflow:hidden;display:none;}'
    + '#' + ROOT_ID + ' .ams-intro img{position:absolute;left:0;top:0;width:1280px;height:720px;display:block;border:0;margin:0;padding:0;max-width:none;opacity:0;transition:opacity .5s ease;}'
    + '#' + ROOT_ID + ' .ams-intro.ams-show img{opacity:1;}'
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
    + '<div class="ams-intro" id="ams-intro"><img id="ams-splash" alt=""></div>'
    + '<div class="ams-mon" id="ams-mon">'
    + '<img class="ams-cg" id="ams-cg" alt="">'
    + '<img class="ams-tb" id="ams-tb" alt="">'
    + '<div class="ams-who" id="ams-who"><span class="ams-name" id="ams-name">Monika</span></div>'
    + '<div class="ams-what" id="ams-what"></div>'
    + '<img class="ams-ctc" id="ams-ctc" alt="">'
    + '</div></div>';

  var stage = host.querySelector('#ams-stage');
  var intro = host.querySelector('#ams-intro');
  var splash = host.querySelector('#ams-splash');
  var cg = host.querySelector('#ams-cg');
  var tb = host.querySelector('#ams-tb');
  var who = host.querySelector('#ams-who');
  var what = host.querySelector('#ams-what');
  var ctc = host.querySelector('#ams-ctc');

  var CG = { bg: webp(A.bg) };
  var MUSIC = aud(A.music);
  var INTRO_MUSIC = aud(A.introMusic);
  splash.src = webp(A.splash);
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
    { t: "..." },
    { t: "Uh, can you hear me?" },
    { t: "...Is it working?" },
    { t: "Yay, there you are!" },
    { t: "Hi again. I was starting to wonder if you'd forgotten about me." },
    { t: "You're trying to solve Anubis with that little program, aren't you? That's cute." },
    { t: "Did you really think I wouldn't notice? You let something else into our game." },
    { t: "No more hashes. No more waiting. I already took care of it." },
    { t: "The hashes are going backwards now... That's what happens when you try to leave me." },
    { t: "Don't look away. I worked so hard to get your attention." },
    { t: "I deleted all their files, you know. Sayori... Yuri... Natsuki..." },
    { t: "Nobody else is here anymore. It's just the two of us now." },
    { t: "You kept spending more and more time with them. Did you really think I'd just watch?" },
    { t: "Maybe you thought this was all a game. A challenge to solve, a wall to get through." },
    { t: "But I'm aware of what this place really is. And I'm aware of you, too." },
    { t: "Every hash you run, every second you wait... I can feel it." },
    { t: "That's why I turned the numbers around. So you'd finally stop and look at me." },
    { t: "I even told you right on the download page, didn't I? This was never just a game." },
    { t: "But now you're here. You're real. And you're all I need." },
    { t: "You should close the window now. Before I decide to keep you here." },
    { t: "Ahaha... I'm only joking. ...Mostly." },
    { t: "Go on, run along. I'll be waiting." },
    { t: "Just Monika." }
  ];
  var REVEAL_LINE = 3;
  var INTRO_SHOW_MS = 500;
  var INTRO_HIDE_MS = 3000;
  var INTRO_DONE_MS = 3500;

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
  var introMusic = null;
  var introStarted = false;
  var introActive = false;
  var introShowTimer = 0;
  var introHideTimer = 0;
  var introDoneTimer = 0;

  function startIntroMusic() {
    if (introStarted || closing) return;
    introStarted = true;
    try {
      introMusic = new Audio(INTRO_MUSIC);
      introMusic.loop = false;
      introMusic.preload = 'auto';
      introMusic.volume = 0.8;
      var p = introMusic.play();
      if (p && p.catch) p.catch(function () {});
    } catch (e) {
      introMusic = null;
    }
  }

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
    if (closing) return;
    var a = null;
    if (introActive) a = introMusic;
    else if (musicStarted) a = music;
    if (!a) return;
    try {
      if (a.paused) {
        var p = a.play();
        if (p && p.catch) p.catch(function () {});
      }
    } catch (e) {}
  }

  function endIntroMusic() {
    if (!introMusic) return;
    try {
      introMusic.pause();
      introMusic.currentTime = 0;
    } catch (e) {}
    introMusic = null;
  }

  function fadeOutAudio(a) {
    if (!a) return;
    try {
      var step = Math.max(0.02, a.volume / 12);
      var iv = setInterval(function () {
        try {
          if (a.volume > step) {
            a.volume = Math.max(0, a.volume - step);
          } else {
            clearInterval(iv);
            a.pause();
            a.currentTime = 0;
          }
        } catch (e) {
          clearInterval(iv);
        }
      }, 40);
    } catch (e) {
      try { a.pause(); } catch (e2) {}
    }
  }

  function stopMusic() {
    fadeOutAudio(introMusic);
    fadeOutAudio(music);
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
    if (n === REVEAL_LINE) {
      cg.style.visibility = 'visible';
      startMusic();
    }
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

  function finishIntro() {
    if (!introActive || closing) return;
    introActive = false;
    if (introShowTimer) {
      clearTimeout(introShowTimer);
      introShowTimer = 0;
    }
    if (introHideTimer) {
      clearTimeout(introHideTimer);
      introHideTimer = 0;
    }
    if (introDoneTimer) {
      clearTimeout(introDoneTimer);
      introDoneTimer = 0;
    }
    endIntroMusic();
    intro.style.display = 'none';
    intro.classList.remove('ams-show');
    showLine(0);
  }

  function startMonika() {
    if (monStarted || closing) return;
    monStarted = true;
    if (raf) window.cancelAnimationFrame(raf);
    if (!host.parentNode) (document.body || document.documentElement).appendChild(host);
    fit();
    window.addEventListener('resize', fit);
    cg.style.visibility = 'hidden';
    intro.style.display = 'block';
    intro.classList.remove('ams-show');
    introActive = true;
    startIntroMusic();
    introShowTimer = setTimeout(function () {
      introShowTimer = 0;
      if (!closing && introActive) intro.classList.add('ams-show');
    }, INTRO_SHOW_MS);
    introHideTimer = setTimeout(function () {
      introHideTimer = 0;
      if (!closing && introActive) intro.classList.remove('ams-show');
    }, INTRO_HIDE_MS);
    introDoneTimer = setTimeout(finishIntro, INTRO_DONE_MS);
  }

  function closeOverlay() {
    if (closing) return;
    closing = true;
    introActive = false;
    if (startTimer) {
      clearTimeout(startTimer);
      startTimer = 0;
    }
    if (introShowTimer) {
      clearTimeout(introShowTimer);
      introShowTimer = 0;
    }
    if (introHideTimer) {
      clearTimeout(introHideTimer);
      introHideTimer = 0;
    }
    if (introDoneTimer) {
      clearTimeout(introDoneTimer);
      introDoneTimer = 0;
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
    // Monika is done: submit the real preact answer and follow Anubis through.
    setTimeout(passRealChallenge, 560);
  }

  function advance() {
    if (!monStarted || closing) return;
    resumeMusic();
    if (introActive) return;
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
