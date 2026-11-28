# blog/

The source of **[the Kex archive](https://celikfana-lab.github.io/anubis-solver/blog/)** — an
original character's lore, published as a static site on GitHub Pages.

This directory is the whole site: Markdown, one Python file, one stylesheet, one
SVG. No JavaScript, no framework, no `node_modules`, no build daemon.

```
blog/
├── site.json          name, tagline, description, pronouns, feed base URL
├── build.py           the builder: Markdown -> HTML, plus feed.xml
├── posts/             dated entries, one file each
├── pages/             character sheet, canon, colophon
├── static/            style.css and the mascot (kex.svg)
└── public/            generated output (gitignored, rebuilt every deploy)
```

## Preview it locally

```bash
python3 blog/build.py                     # -> blog/public/
python3 -m http.server 8000 -d blog/public
# open http://localhost:8000
```

`build.py` also has `--check`, which walks every page and fails if any relative
link or image points at a file that does not exist. Run it before you push:

```bash
python3 blog/build.py --check
```

## Publish it

The repository already deploys GitHub Pages as an Actions artifact (see
`.github/workflows/pages.yml`, which publishes `web/`). That workflow now also
builds this blog into `web/blog` before uploading, so:

1. Push to `main` with changes under `blog/` (or run the workflow by hand:
   **Actions → pages → Run workflow**).
2. Wait for the `deploy` job.
3. Your site is at **https://celikfana-lab.github.io/anubis-solver/blog/**.

One-time settings, if Pages is not already on: **Settings → Pages → Build and
deployment → Source: GitHub Actions**. That is the only click.

If you ever move to a custom domain, change `base_url` in `site.json` to match
(it is only used for the RSS feed's absolute links) and add the domain under
**Settings → Pages → Custom domain**.

## Add an entry

Create `blog/posts/0006-something.md`. The `0006-` prefix keeps files in
reading order; the page URL is the filename without `.md`.

```markdown
---
title: The night the intercom broke
date: 2026-12-02
summary: One sentence for the index and the feed.
tags: clinic, procedure
---

First paragraph. A blank line starts a new paragraph.

## A heading

> A blockquote, which the stylesheet renders with a brass rule.

- a list item
- another one
```

Then rebuild. The entry appears on the index and in `feed.xml` automatically,
sorted by `date`.

Supported in the Markdown: headings, paragraphs, bold/italic/strikethrough,
links, images, lists, blockquotes, fenced code, `---`, and pipe tables. Raw HTML
is escaped on purpose — if you need something exotic, put it in a page template
in `build.py` instead.

## Rename the character

`site.json` is the single source of truth. `{{name}}`, `{{pronouns}}`,
`{{tagline}}`, and the rest are substituted into every page and every entry at
build time, so changing this:

```json
"name": "Kex",
"pronouns": "they/them"
```

renames the character across the whole site, including `feed.xml`. No find and
replace. (If you want a different mascot, replace `static/kex.svg` and update the
`alt` text on the index in `build.py`.)

## Change the look

Everything is in `static/style.css`, at the top:

```css
:root {
  --bg: #0f0d0b;      /* page */
  --ink: #ece6da;     /* body text */
  --brass: #d3a53a;   /* links, accents, the drop cap */
  --measure: 40rem;   /* column width */
}
```

## Ground rules for the content

The character is fiction. The memes it is built from are other people's work and
are linked, not reproduced. Nothing here is affiliated with Know Your Meme,
idksterling, DDLC, any pigeon, or any semiconductor company, and the honeypot
entry is about a meme rather than a person. Keep it that way when you add
entries.
