# Anubis browser behavior extensions (PR 2156)

**Status: open draft, not merged.** This page documents the protocol proposed in
[TecharoHQ/anubis#2156](https://github.com/TecharoHQ/anubis/pull/2156) and what
it takes to complete it without a browser. It is not a description of shipped
Anubis behavior, and it is not a vulnerability report. Authorized testing only.

## Intro

PR 2156 adds five opt-in challenge extensions:

| extension | the browser is supposed to |
|---|---|
| `css-image` | load a stylesheet, follow its background image, and acknowledge a successful decode |
| `image-answer` | read a 128-bit answer out of PNG pixels with a canvas |
| `module-chain` | execute an ES module that imports a challenge-specific dependency |
| `svg-answer` | measure randomized SVG rectangles under nested integer transforms |
| `worker-handshake` | run a Web Worker helper and return a nonce-bound answer |

The PR describes them as requiring "additional browser work before Anubis
issues an authentication token". The important word is *browser*. What the
server actually observes is a few ordinary HTTP requests and a POSTed string.
The same result can be produced by any HTTP client that can parse CSS, PNG,
JavaScript, SVG, or HTML. No CSS engine, DOM, canvas, SVG layout engine, ES
module loader, or Worker is required.

That does not make the patch malicious or pointless. It is a speed bump for
naive proof-of-work-only bots. It is not a browser attestation, and it should
not be used as one.

## The shared shape

Every extension implements the existing `extension.Impl` interface plus a new
`JavaScriptExtension` interface:

```go
Head(r *http.Request, ch *challenge.Challenge) templ.Component
Setup(mux *http.ServeMux, st store.Interface) error
Validate(r *http.Request, lg *slog.Logger, in *challenge.ValidateInput) error
RequiresJavaScript() bool
```

The flow is:

1. `Head()` renders when the challenge page is served. It creates per-challenge
   state in the store and writes a `<script>` tag with `data-*` URLs.
2. The script fetches challenge-specific resources and POSTs a token or answer
   to an `/answer` or `/complete` endpoint.
3. `Validate()` checks that the completion record exists and matches the issued
   state.
4. `lib/anubis.go` calls extension `Validate()` only **after** the base
   challenge (`fast`, `sha256`, `argon2id`, `hashx`, ...) has already passed.

The state is keyed by challenge ID, lives for 30 minutes, and is not bound to
the test cookie, IP address, User-Agent, or the client that loaded the page.
The code uses canonical UUID checks, `subtle.ConstantTimeCompare`, and
`Cache-Control: no-store`, which are good implementation details. They do not
change the fact that the answer is handed to whoever asks for the resource.

## The five extensions

### `css-image`

The page carries:

```html
<script src="/.within.website/x/cmd/anubis/static/js/css-image.mjs"
        data-css-url="/.within.website/x/cmd/anubis/ext/css-image/<id>/style.css"
        data-complete-url="/.within.website/x/cmd/anubis/ext/css-image/<id>/complete"
        data-probe-id="anubis-css-image-<id>"></script>
```

The stylesheet response is:

```css
#anubis-css-image-<id>{background-image:url(".../<token>.png")}
```

The bypass:

```http
GET  .../ext/css-image/<id>/style.css
GET  .../static/img/css-image/<id>/<token>.png
POST .../ext/css-image/<id>/complete        <token>
```

`complete` requires that both the stylesheet and image GETs were recorded, but
the image is only a 1x1 PNG and the token is in its URL. There is nothing to
decode and no CSS to lay out. A regex for `url("...")` is enough.

### `image-answer`

The page carries `data-image-url` and `data-answer-url`. The image is a 128x1
grayscale PNG: one pixel per bit, black for `0`, white for `1`.

```http
GET  .../static/img/image-answer/<id>.png
POST .../ext/image-answer/<id>/answer      0101...   (128 characters)
```

The browser script uses a canvas, `getImageData`, and checks that every pixel is
pure black or white. A script uses `zlib`, Pillow, or any PNG decoder and reads
the same 128 pixels. The canvas is not part of the proof; the pixels are.

### `module-chain`

The page carries `data-challenge-id`, `data-root-url`, and `data-answer-url`.
`root.mjs` imports `dependency.mjs`; the dependency response contains:

```js
export const token = "<32 hex chars>";
```

The bypass:

```http
GET  .../ext/module-chain/<id>/dependency.mjs
POST .../ext/module-chain/<id>/answer      <token>
```

No module loader is involved, and the answer endpoint does not record that
`root.mjs` or `dependency.mjs` was fetched. It only compares the POST body to
the issued token. Fetching the dependency file directly is enough.

### `svg-answer`

The scene contains eight rectangles under two nested transforms:

```xml
<g transform="translate(tx1 ty1) scale(sx1 sy1)">
  <g transform="translate(tx2 ty2) scale(sx2 sy2)">
    <rect id="rect-0" x="..." y="..." width="..." height="..."/>
  </g>
</g>
```

The server's answer for each rectangle is the affine result:

```
x' = tx1 + sx1 * (tx2 + sx2 * x)
y' = ty1 + sy1 * (ty2 + sy2 * y)
w' = sx1 * sx2 * w
h' = sy1 * sy2 * h
```

The bypass:

```http
GET  .../ext/svg-answer/<id>/scene.svg
POST .../ext/svg-answer/<id>/answer        x',y',w',h';...   (8 rectangles)
```

The browser uses `getBBox()` and `getScreenCTM()`. A script parses the XML and
does the same integer arithmetic. The generated transform is simple enough that
a regular expression over `translate(...) scale(...)` works.

### `worker-handshake`

The page carries `data-worker-url`, `data-answer-url`, and a 32-hex
`data-nonce`. The helper response contains:

```js
self.__anubisWorkerHandshakeToken = "<32 hex chars>";
```

The bypass:

```http
GET  .../ext/worker-handshake/<id>/helper.js
POST .../ext/worker-handshake/<id>/answer  <token>:<nonce>
```

The browser starts a `Worker`, calls `importScripts("./helper.js")`, and posts
the nonce back. A script fetches `helper.js`, regexes the token, reads the nonce
from the page, and POSTs the two joined by a colon. No Worker is created.

## Why it does not work as a bot boundary

1. **The secrets are the resources.** The CSS contains the image token, the PNG
   contains the image answer, `dependency.mjs` contains the module token,
   `scene.svg` contains the geometry, and `helper.js` contains the worker token.
   The server hands each one to any client that requests it.

2. **The client-side checks are not observable.** `image.decode()`,
   `naturalWidth`, canvas pixel checks, `getBBox()`, `getScreenCTM()`, and the
   Worker handshake only constrain the honest browser script. A bot never calls
   those APIs, so there is nothing for the server to verify.

3. **There is no client binding.** State is keyed by challenge ID alone. It is
   not tied to the test cookie, source IP, User-Agent, TLS session, or a
   server-issued nonce that only that client knows. Once the ID is known, the
   extension side can be completed by any HTTP client.

4. **The only chain is `css-image`.** It requires a stylesheet GET and an image
   GET before `/complete`. That is two requests. The other extensions do not
   even record that their resources were fetched; they only compare the POSTed
   value to the stored secret.

5. **The PR's own tests demonstrate the bypass.** The extension tests are not
   browser tests. They use `png.Decode` and a pixel loop for `image-answer`,
   `encoding/xml` for `svg-answer`, and a regex over `helper.js` for
   `worker-handshake`. Those are exactly the operations a plain HTTP client
   performs.

The base challenge still has to be solved. If the policy uses `fast` at
difficulty 1, the whole gate is already cheap; if it uses `argon2id` or `hashx`,
the base proof of work is the real cost and the extensions add almost nothing.
The extensions are a speed bump on top of the speed bump, not a new security
boundary.

## What would make it different

- Bind the issued state to the client's test cookie, IP/UA, or a server-issued
  session secret, so another client cannot complete it.
- Make the answer depend on a server-issued one-time computation rather than a
  readable resource value, and verify that computation server-side.
- Use real attestation (WebAuthn, signed runtime measurement) if the goal is to
  distinguish a browser from an HTTP client.
- Treat the result as a heuristic, not an authorization decision. A determined
  client can always automate a client-side check; the question is only cost.

## Receipts

The claim is checkable against the draft PR itself:

```bash
gh pr view 2156 --repo TecharoHQ/anubis --json state,title,isDraft,headRefName
gh pr diff 2156 --repo TecharoHQ/anubis | less
```

The interesting files in the diff are:

```
lib/challenge/extension/css-image/cssimage.go
lib/challenge/extension/image-answer/imageanswer.go
lib/challenge/extension/module-chain/modulechain.go
lib/challenge/extension/svg-answer/svganswer.go
lib/challenge/extension/worker-handshake/workerhandshake.go
```

The upstream tests that already solve the extensions without a browser are:

```
lib/challenge/extension/css-image/cssimage_test.go          imageURL()
lib/challenge/extension/image-answer/imageanswer_test.go    answerFromImage()
lib/challenge/extension/svg-answer/svganswer_test.go        geometryAnswer()
lib/challenge/extension/worker-handshake/workerhandshake_test.go  answer()
```

This repository does not ship a bypass tool for the draft. The point of this
page is the protocol and the threat model, not a new client.

## Scope

Only test systems you are authorized to test. The extensions are opt-in and
default policies are unchanged, so this is a critique of a proposed feature,
not a claim that every Anubis deployment is affected.
