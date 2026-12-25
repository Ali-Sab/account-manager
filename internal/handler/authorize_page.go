package handler

import (
	_ "embed"
	"encoding/base64"
	"html/template"
	"net"
	"net/http"
	"strings"
)

//go:embed assets/inter-latin-wght-normal.woff2
var interFontData []byte

//go:embed assets/jetbrains-mono-latin-wght-normal.woff2
var monoFontData []byte

//go:embed assets/authorize.css
var authorizeCSSRaw string

type authorizePageData struct {
	ClientName          string
	ClientID            string
	RedirectURI         string
	CodeChallenge       string
	CodeChallengeMethod string
	State               string
	ErrorMsg            string
	ErrorField          string
	Username            string
	CSRFToken           string
	Host                string
	HostFull            string
}

// hostParts splits a request Host (with optional port) into the short host
// label and the full host, matching the SPA topbar.
func hostParts(hostport string) (short, full string) {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	full = host
	short = host
	if i := strings.Index(host, "."); i > 0 {
		short = host[:i]
	}
	return short, full
}

var authorizePageTmpl *template.Template

func init() {
	fonts := `@font-face {
  font-family: "Inter"; font-style: normal; font-weight: 100 900; font-display: swap;
  src: url(data:font/woff2;base64,` + base64.StdEncoding.EncodeToString(interFontData) + `) format("woff2");
}
@font-face {
  font-family: "JetBrains Mono"; font-style: normal; font-weight: 100 800; font-display: swap;
  src: url(data:font/woff2;base64,` + base64.StdEncoding.EncodeToString(monoFontData) + `) format("woff2");
}`
	css := authorizeCSSRaw
	css = strings.ReplaceAll(css, `url("/accounts/fonts/inter-latin-wght-normal.woff2")`,
		`url(data:font/woff2;base64,`+base64.StdEncoding.EncodeToString(interFontData)+`)`)
	css = strings.ReplaceAll(css, `url("/accounts/fonts/jetbrains-mono-latin-wght-normal.woff2")`,
		`url(data:font/woff2;base64,`+base64.StdEncoding.EncodeToString(monoFontData)+`)`)
	page := strings.Replace(authorizePageHTML, "/*__FONTS__*/", fonts, 1)
	page = strings.Replace(page, "/*__CSS__*/", css, 1)
	authorizePageTmpl = template.Must(template.New("auth").Parse(page))
}

func renderAuthorizePage(w http.ResponseWriter, data authorizePageData) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	authorizePageTmpl.Execute(w, data) //nolint:errcheck
}

const authorizePageHTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="color-scheme" content="light dark">
<meta name="theme-color" content="#f7f5f0">
<title>Authorize {{.ClientName}} — Homelab</title>
<script>
/* Pre-paint theme: same contract as homelab-ui theme.js / the family index.html. */
(function () {
  try {
    var known = { aurora: ["nebula","ember","tide","flora","dusk","ice"], paper: ["violet","terracotta","forest","harbor","plum","ochre"] };
    var q = new URLSearchParams(location.search);
    var pt = q.get("theme"), ps = q.get("scheme"), family = "", scheme = "";
    if (pt && known[pt]) {
      family = pt;
      scheme = (ps && known[pt].indexOf(ps) >= 0) ? ps : (localStorage.getItem("theme-" + pt) || "").replace(pt + "-", "") || known[pt][0];
    } else {
      var stored = localStorage.getItem("theme") || "";
      var i = stored.indexOf("-");
      if (i > 0) {
        family = stored.slice(0, i);
        scheme = stored.slice(i + 1);
        if (!known[family] || known[family].indexOf(scheme) < 0) { family = ""; scheme = ""; }
      }
      if (!family) {
        var light = window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches;
        family = light ? "paper" : "aurora";
        scheme = light ? "violet" : "nebula";
      }
    }
    document.documentElement.dataset.theme = family;
    document.documentElement.dataset.scheme = scheme;
    var meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.setAttribute("content", family === "aurora" ? "#0a0e19" : scheme === "forest" ? "#f5faf5" : "#f7f5f0");
  } catch (e) {}
})();
</script>
<style>/*__FONTS__*/</style>
<style>/*__CSS__*/</style>
</head>
<body>
<a class="skip" href="#main">Skip to main content</a>
<div class="shell">
  <header class="topbar panel">
    <a class="brand" href="/" aria-label="Homelab home"><span class="mark" aria-hidden="true"></span><span>Homelab</span><span class="host" title="{{.HostFull}}">{{.Host}}</span></a>
    <div class="topbar-right">
      <span class="theme-picker" id="themePicker">
        <button type="button" class="pill" id="themeBtn" aria-expanded="false" aria-controls="theme-panel">Theme</button>
        <div id="themePanelHost" hidden></div>
      </span>
    </div>
  </header>
  <main class="auth" id="main">
    <section class="plate" aria-label="About this page">
      <p class="eyebrow">Account Manager</p>
      <h1 class="h1">Authorize {{.ClientName}}</h1>
      <p class="lede">{{.ClientName}} wants to use your homelab account. Sign in to allow it — other apps on this Pi reuse this sign-in while you stay signed in.</p>
      <div class="dplate">
        <p class="dplate-title"><span class="dot" aria-hidden="true"></span>This request</p>
        <dl>
          <dt>Client</dt><dd class="client">{{.ClientName}}</dd>
          <dt>Returns to</dt><dd class="mono">{{.RedirectURI}}</dd>
          <dt>Shares</dt><dd>Your username and whether you’re an admin</dd>
          <dt>Never sees</dt><dd class="quiet">Your password, email or passkeys</dd>
        </dl>
      </div>
    </section>
    <section class="card panel" aria-label="Sign in and allow">
      <h2>Sign in to allow {{.ClientName}}</h2>
      <p class="sub">Use your username, password and the 6-digit code from your authenticator app.</p>
      {{if .ErrorMsg}}<div class="alert alert-danger" id="form-alert" role="alert"><svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><circle cx="12" cy="12" r="9"/><path d="M12 7.5v5.5"/><path d="M12 16.6h.01"/></svg><span>{{.ErrorMsg}}</span></div>{{end}}
      <form method="POST" action="authorize">
        <input type="hidden" name="client_id"             value="{{.ClientID}}">
        <input type="hidden" name="redirect_uri"          value="{{.RedirectURI}}">
        <input type="hidden" name="code_challenge"        value="{{.CodeChallenge}}">
        <input type="hidden" name="code_challenge_method" value="{{.CodeChallengeMethod}}">
        <input type="hidden" name="state"                 value="{{.State}}">
        <div class="field">
          <div class="field-top"><label for="username">Username</label></div>
          <input class="input" type="text" id="username" name="username" value="{{.Username}}" autocomplete="username" autocapitalize="none" autocorrect="off" spellcheck="false" required{{if eq .ErrorField "username"}} aria-invalid="true" aria-describedby="form-alert" autofocus{{end}}>
        </div>
        <div class="field">
          <div class="field-top"><label for="password">Password</label></div>
          <div class="pw-wrap">
            <input class="input" type="password" id="password" name="password" autocomplete="current-password" required{{if eq .ErrorField "password"}} aria-invalid="true" aria-describedby="form-alert" autofocus{{end}}>
            <button type="button" class="reveal" id="password-show" aria-controls="password" aria-pressed="false" aria-label="Show password">Show</button>
          </div>
        </div>
        <div class="field">
          <div class="field-top"><label for="totp">Authenticator code</label></div>
          <input class="input otp" type="text" id="totp" name="totp" inputmode="numeric" maxlength="6" autocomplete="one-time-code" autocapitalize="none" autocorrect="off" spellcheck="false" required{{if eq .ErrorField "totp"}} aria-invalid="true" aria-describedby="form-alert totp-hint" autofocus{{else}} aria-describedby="totp-hint"{{end}}>
          <div class="hint" id="totp-hint">Codes change every 30 seconds.</div>
        </div>
        <input type="hidden" name="_csrf" value="{{.CSRFToken}}">
        <button type="submit" name="decision" value="allow" class="btn btn-primary btn-full mt-16">Sign in &amp; allow</button>
        <div class="center mt-8"><button type="submit" name="decision" value="deny" class="btn btn-text">Cancel</button></div>
      </form>
    </section>
  </main>
  <footer class="foot">
    <a href="/"><svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><path d="M19 12H6"/><path d="M11 7l-5 5 5 5"/></svg>Homelab home</a>
    <span>Account Manager <span class="sep">·</span> one sign-in for every app on this Pi</span>
  </footer>
</div>
<script>
(function () {
  'use strict';
  var THEMES = {
    aurora: { label: 'Aurora', schemes: { nebula: 'Nebula', ember: 'Ember', tide: 'Tide', flora: 'Flora', dusk: 'Dusk', ice: 'Ice' } },
    paper: { label: 'Paper', schemes: { violet: 'Violet', terracotta: 'Terracotta', forest: 'Forest', harbor: 'Harbor', plum: 'Plum', ochre: 'Ochre' } }
  };
  var FALLBACK = { aurora: 'nebula', paper: 'violet' };
  function ls(k) { try { return localStorage.getItem(k); } catch (e) { return null; } }
  function lsSet(k, v) { try { localStorage.setItem(k, v); } catch (e) {} }
  var root = document.documentElement;
  function splitId(id) {
    if (typeof id !== 'string') return null;
    var i = id.indexOf('-'); if (i < 0) return null;
    var f = id.slice(0, i), s = id.slice(i + 1);
    if (!THEMES[f] || !Object.prototype.hasOwnProperty.call(THEMES[f].schemes, s)) return null;
    return { family: f, scheme: s };
  }
  function prefFromStored(family) {
    var v = ls('theme-' + family);
    if (!v) return null;
    if (v.indexOf(family + '-') === 0) v = v.slice(family.length + 1);
    return Object.prototype.hasOwnProperty.call(THEMES[family].schemes, v) ? v : null;
  }
  function cur() { return { family: root.dataset.theme, scheme: root.dataset.scheme }; }
  function themeId() { var c = cur(); return c.family + '-' + c.scheme; }
  function lastSchemeFor(family) {
    var c = cur();
    if (c.family === family) return c.scheme;
    return prefFromStored(family) || FALLBACK[family];
  }
  function setTheme(id) {
    var p = splitId(id); if (!p) return;
    root.dataset.theme = p.family; root.dataset.scheme = p.scheme;
    lsSet('theme', id); lsSet('theme-' + p.family, p.scheme);
    renderPanel();
  }
  var btn = document.getElementById('themeBtn');
  var host = document.getElementById('themePanelHost');
  var wrap = document.getElementById('themePicker');
  function panelHTML() {
    var p = splitId(themeId()) || { family: 'aurora', scheme: 'nebula' };
    var cards = Object.keys(THEMES).map(function (fam) {
      var active = p.family === fam;
      var sch = active ? p.scheme : lastSchemeFor(fam);
      return '<button type="button" class="theme-card" id="tf-' + fam + '" data-theme-id="' + fam + '-' + sch + '" aria-pressed="' + active + '">' +
        '<span class="tp" data-theme="' + fam + '" data-scheme="' + sch + '" aria-hidden="true"><span class="tp-title"></span><span class="tp-row"><i></i><i></i><i></i></span><span class="tp-btn"></span></span>' +
        '<span class="tp-name">' + THEMES[fam].label + '</span></button>';
    }).join('');
    var swatches = Object.keys(THEMES[p.family].schemes).map(function (sch) {
      var id = p.family + '-' + sch;
      var active = themeId() === id;
      return '<button type="button" class="swatch" id="ts-' + id + '" data-theme-id="' + id + '" aria-pressed="' + active + '">' +
        '<span class="sw-name">' + THEMES[p.family].schemes[sch] + '</span>' +
        '<span class="sw-dots" data-theme="' + p.family + '" data-scheme="' + sch + '" aria-hidden="true"><i></i><i></i><i></i><i></i></span></button>';
    }).join('');
    return '<div class="theme-panel" id="theme-panel" role="group" aria-label="Theme"><div class="theme-gallery">' + cards + '</div><div class="scheme-gallery">' + swatches + '</div></div>';
  }
  function openPanel() { host.innerHTML = panelHTML(); host.hidden = false; btn.setAttribute('aria-expanded', 'true'); }
  function closePanel(focusBtn) { host.hidden = true; host.innerHTML = ''; btn.setAttribute('aria-expanded', 'false'); if (focusBtn) btn.focus(); }
  function renderPanel() {
    if (host.hidden) return;
    var active = document.activeElement && document.activeElement.id;
    host.innerHTML = panelHTML();
    if (active) { var el = document.getElementById(active); if (el) el.focus(); }
  }
  if (btn && host && wrap) {
    btn.addEventListener('click', function () { if (host.hidden) openPanel(); else closePanel(false); });
    host.addEventListener('click', function (e) {
      e.stopPropagation();
      var b = e.target.closest('[data-theme-id]'); if (!b) return;
      setTheme(b.getAttribute('data-theme-id'));
      var el = document.getElementById(b.id); if (el) el.focus();
    });
    document.addEventListener('click', function (e) { if (!host.hidden && !wrap.contains(e.target)) closePanel(false); });
    document.addEventListener('keydown', function (e) { if (e.key === 'Escape' && !host.hidden) closePanel(true); });
  }
  var show = document.getElementById('password-show');
  if (show) show.addEventListener('click', function () {
    var pw = document.getElementById('password'); if (!pw) return;
    var on = show.getAttribute('aria-pressed') === 'true';
    pw.type = on ? 'password' : 'text';
    show.setAttribute('aria-pressed', on ? 'false' : 'true');
    show.setAttribute('aria-label', on ? 'Show password' : 'Hide password');
    show.textContent = on ? 'Show' : 'Hide';
  });
})();
</script>
</body>
</html>`
