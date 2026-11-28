#!/usr/bin/env python3
"""Build the OC archive.

Markdown in, static HTML out. No dependencies, no JavaScript, no build daemon.
Python 3.9+.

    python3 blog/build.py                  # -> blog/public/
    python3 blog/build.py --out web/blog   # what CI does
    python3 blog/build.py --check          # build, then verify every local link

Every page is written with relative links, so the result works from a file://
URL and from any subdirectory of any host.
"""

from __future__ import annotations

import argparse
import html
import json
import re
import shutil
import sys
from datetime import date
from pathlib import Path

HERE = Path(__file__).resolve().parent
POSTS = HERE / "posts"
PAGES = HERE / "pages"
STATIC = HERE / "static"

FRONT_MATTER = re.compile(r"\A---\r?\n(.*?)\r?\n---\r?\n", re.S)


# ---------------------------------------------------------------- front matter

def split_front_matter(text: str) -> tuple[dict[str, str], str]:
    meta: dict[str, str] = {}
    m = FRONT_MATTER.match(text)
    if m:
        for line in m.group(1).splitlines():
            if ":" in line and not line.lstrip().startswith("#"):
                key, value = line.split(":", 1)
                meta[key.strip()] = value.strip().strip('"').strip("'")
        text = text[m.end():]
    return meta, text


def substitute(text: str, ctx: dict[str, str]) -> str:
    for key, value in ctx.items():
        text = text.replace("{{" + key + "}}", value)
    return text


# -------------------------------------------------------------------- markdown

def inline(text: str) -> str:
    """Inline spans, on already-substituted text. Raw HTML is not allowed."""
    codes: list[str] = []

    def stash(m: re.Match[str]) -> str:
        codes.append(m.group(1))
        return f"\x00{len(codes) - 1}\x00"

    text = re.sub(r"`([^`]+)`", stash, text)
    text = html.escape(text, quote=False)
    text = re.sub(r"!\[([^\]]*)\]\(([^)\s]+)\)", r'<img src="\2" alt="\1">', text)
    text = re.sub(r"\[([^\]]+)\]\(([^)\s]+)\)", r'<a href="\2">\1</a>', text)
    text = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", text)
    text = re.sub(r"(?<![\w*])\*([^*\n]+)\*(?![\w*])", r"<em>\1</em>", text)
    text = re.sub(r"~~([^~]+)~~", r"<del>\1</del>", text)
    return re.sub(
        r"\x00(\d+)\x00",
        lambda m: "<code>" + html.escape(codes[int(m.group(1))]) + "</code>",
        text,
    )


BLOCK_START = re.compile(r"^(#{1,6}\s|>|\||```|[-*]\s|\d+\.\s|(-{3,}|\*{3,}|_{3,})\s*$)")


def render_md(text: str) -> str:
    lines = text.split("\n")
    out: list[str] = []
    i = 0
    while i < len(lines):
        raw = lines[i]
        s = raw.strip()
        if not s:
            i += 1
            continue

        # fenced code
        if s.startswith("```"):
            lang = s[3:].strip()
            i += 1
            buf: list[str] = []
            while i < len(lines) and not lines[i].strip().startswith("```"):
                buf.append(lines[i])
                i += 1
            i += 1
            cls = f' class="language-{html.escape(lang)}"' if lang else ""
            out.append(f"<pre><code{cls}>{html.escape(chr(10).join(buf))}</code></pre>")
            continue

        # heading
        m = re.match(r"^(#{1,6})\s+(.*)$", s)
        if m:
            level = len(m.group(1))
            out.append(f"<h{level}>{inline(m.group(2))}</h{level}>")
            i += 1
            continue

        # horizontal rule
        if re.fullmatch(r"(-{3,}|\*{3,}|_{3,})", s):
            out.append("<hr>")
            i += 1
            continue

        # table
        if s.startswith("|") and i + 1 < len(lines) and re.fullmatch(
            r"\|[\s:\-|]+\|", lines[i + 1].strip()
        ):
            header = [c.strip() for c in s.strip("|").split("|")]
            i += 2
            rows: list[list[str]] = []
            while i < len(lines) and lines[i].strip().startswith("|"):
                rows.append([c.strip() for c in lines[i].strip().strip("|").split("|")])
                i += 1
            t = ["<table><thead><tr>"]
            t += [f"<th>{inline(c)}</th>" for c in header]
            t.append("</tr></thead><tbody>")
            for row in rows:
                t.append("<tr>" + "".join(f"<td>{inline(c)}</td>" for c in row) + "</tr>")
            t.append("</tbody></table>")
            out.append("".join(t))
            continue

        # blockquote
        if s.startswith(">"):
            buf = []
            while i < len(lines) and lines[i].strip().startswith(">"):
                buf.append(lines[i].strip()[1:].strip())
                i += 1
            out.append("<blockquote>" + render_md("\n".join(buf)) + "</blockquote>")
            continue

        # lists
        if re.match(r"^[-*]\s+", s):
            items = []
            while i < len(lines) and re.match(r"^[-*]\s+", lines[i].strip()):
                items.append(lines[i].strip()[2:].strip())
                i += 1
            out.append("<ul>" + "".join(f"<li>{inline(x)}</li>" for x in items) + "</ul>")
            continue
        if re.match(r"^\d+\.\s+", s):
            items = []
            while i < len(lines) and re.match(r"^\d+\.\s+", lines[i].strip()):
                items.append(re.sub(r"^\d+\.\s+", "", lines[i].strip()))
                i += 1
            out.append("<ol>" + "".join(f"<li>{inline(x)}</li>" for x in items) + "</ol>")
            continue

        # paragraph
        buf = [s]
        i += 1
        while i < len(lines):
            nxt = lines[i].strip()
            if not nxt or BLOCK_START.match(nxt):
                break
            buf.append(nxt)
            i += 1
        out.append("<p>" + inline(" ".join(buf)) + "</p>")

    return "\n".join(out)


# ------------------------------------------------------------------- templates

BASE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<meta name="description" content="{description}">
<meta property="og:title" content="{title}">
<meta property="og:description" content="{description}">
<link rel="stylesheet" href="{rel}static/style.css">
<link rel="icon" href="{rel}static/kex.svg" type="image/svg+xml">
<link rel="alternate" type="application/rss+xml" title="{site} — feed" href="{rel}feed.xml">
</head>
<body>
<a class="skip" href="#main">Skip to content</a>
<header class="masthead">
  <a class="wordmark" href="{rel}index.html">{site}</a>
  <nav>{nav}</nav>
</header>
<main id="main">
{body}
</main>
<footer class="colophon">
  <p>{site} · <span class="mono">{tagline}</span></p>
  <p>An original character. Fiction, unless it isn't. <a href="{rel}about.html">Colophon</a> ·
  <a href="{rel}feed.xml">RSS</a></p>
</footer>
</body>
</html>
"""

POST_TMPL = """<article class="post">
  <p class="kicker">{kicker}</p>
  <h1>{title}</h1>
  <p class="standfirst">{summary}</p>
  <div class="prose">
{body}
  </div>
  <p class="endmark" aria-hidden="true">❦</p>
</article>
<nav class="pager">
  {prev}
  <a href="{rel}index.html">All entries</a>
  {next}
</nav>
"""


def nav_html(site: dict, rel: str) -> str:
    items = [
        ("index.html", "Archive"),
        ("characters.html", "Character"),
        ("canon.html", "Canon"),
        ("about.html", "About"),
    ]
    return " ".join(f'<a href="{rel}{href}">{label}</a>' for href, label in items)


def page_head(title: str, description: str, site: dict) -> str:
    return title if title == site["name"] else f"{title} — {site['name']}"


def write_page(out: Path, path: str, title: str, description: str, body: str,
               site: dict, rel: str) -> None:
    dest = out / path
    dest.parent.mkdir(parents=True, exist_ok=True)
    doc = BASE.format(
        title=html.escape(page_head(title, description, site)),
        description=html.escape(description),
        site=html.escape(site["name"]),
        tagline=html.escape(site["tagline"]),
        nav=nav_html(site, rel),
        rel=rel,
        body=body,
    )
    dest.write_text(doc, encoding="utf-8")


# ------------------------------------------------------------------------ build

def load_docs(directory: Path, ctx: dict[str, str]) -> list[dict]:
    docs = []
    for path in sorted(directory.glob("*.md")):
        meta, body = split_front_matter(path.read_text(encoding="utf-8"))
        slug = meta.get("slug") or path.stem
        date_str = meta.get("date", "")
        docs.append(
            {
                "slug": slug,
                "meta": meta,
                "body": substitute(body, ctx),
                "title": substitute(meta.get("title", slug), ctx),
                "summary": substitute(meta.get("summary", ""), ctx),
                "date": date_str,
                "date_obj": date.fromisoformat(date_str) if date_str else None,
                "tags": [t.strip() for t in meta.get("tags", "").split(",") if t.strip()],
            }
        )
    return docs


def human_date(d: date | None) -> str:
    return d.strftime("%d %B %Y").lstrip("0") if d else "undated"


def build(out: Path) -> None:
    site = json.loads((HERE / "site.json").read_text(encoding="utf-8"))
    ctx = {k: str(v) for k, v in site.items()}

    posts = load_docs(POSTS, ctx)
    pages = load_docs(PAGES, ctx)
    posts.sort(key=lambda p: (p["date_obj"] or date.min), reverse=True)

    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    shutil.copytree(STATIC, out / "static")

    # index
    teaser = [
        f'<li><a href="posts/{p["slug"]}.html">{html.escape(p["title"])}</a>'
        f'<span class="date mono">{human_date(p["date_obj"])}</span>'
        f'<span class="blurb">{html.escape(p["summary"])}</span></li>'
        for p in posts
    ]
    index_body = f"""<section class="hero">
  <img class="mascot" src="static/kex.svg" alt="A brass key with a face, wearing a small asset tag.">
  <div>
    <h1>{html.escape(site["name"])}</h1>
    <p class="standfirst">{html.escape(site["tagline"])}</p>
    <p class="hero-copy">{html.escape(site["description"])}</p>
    <p><a class="button" href="characters.html">Meet the character</a>
       <a class="button ghost" href="canon.html">Read the canon</a></p>
  </div>
</section>
<h2 class="rule">Entries</h2>
<ol class="entries">
{chr(10).join(teaser)}
</ol>"""
    write_page(out, "index.html", site["name"], site["description"], index_body, site, "")

    # standalone pages
    for p in pages:
        write_page(out, f'{p["slug"]}.html', p["title"], p["summary"], f"""<article class="page">
  <div class="prose">
{render_md(p["body"])}
  </div>
</article>""", site, "")

    # posts
    for i, p in enumerate(posts):
        newer = posts[i - 1] if i > 0 else None
        older = posts[i + 1] if i + 1 < len(posts) else None
        prev_link = (
            f'<a href="{newer["slug"]}.html">← {html.escape(newer["title"])}</a>'
            if newer else "<span></span>"
        )
        next_link = (
            f'<a href="{older["slug"]}.html">{html.escape(older["title"])} →</a>'
            if older else "<span></span>"
        )
        body = POST_TMPL.format(
            kicker=f'<span class="mono">{human_date(p["date_obj"])}</span>'
                   + (" · " + " / ".join(html.escape(t) for t in p["tags"]) if p["tags"] else ""),
            title=html.escape(p["title"]),
            summary=html.escape(p["summary"]),
            body=render_md(p["body"]),
            prev=prev_link,
            next=next_link,
            rel="../",
        )
        write_page(out, f'posts/{p["slug"]}.html', p["title"], p["summary"], body, site, "../")

    # feed
    items = []
    for p in posts:
        url = site["base_url"] + f'posts/{p["slug"]}.html'
        items.append(f"""    <item>
      <title>{html.escape(p["title"])}</title>
      <link>{html.escape(url)}</link>
      <guid isPermaLink="true">{html.escape(url)}</guid>
      <pubDate>{p["date_obj"].strftime("%a, %d %b %Y 00:00:00 +0000") if p["date_obj"] else ""}</pubDate>
      <description>{html.escape(p["summary"])}</description>
    </item>""")
    feed = f"""<?xml version="1.0" encoding="utf-8"?>
<rss version="2.0">
  <channel>
    <title>{html.escape(site["name"])}</title>
    <link>{html.escape(site["base_url"])}</link>
    <description>{html.escape(site["description"])}</description>
    <language>en</language>
{chr(10).join(items)}
  </channel>
</rss>
"""
    (out / "feed.xml").write_text(feed, encoding="utf-8")

    print(f"built {len(posts)} posts and {len(pages)} pages -> {out}")


# ------------------------------------------------------------------------ check

LOCAL_LINK = re.compile(r'(?:href|src)="([^"]+)"')


def check(out: Path) -> int:
    problems = 0
    for doc in out.rglob("*.html"):
        text = doc.read_text(encoding="utf-8")
        for target in LOCAL_LINK.findall(text):
            if target.startswith(("http://", "https://", "mailto:", "#", "data:", "//")):
                continue
            path = (doc.parent / target.split("#")[0]).resolve()
            if not path.exists():
                print(f"missing: {doc.relative_to(out)} -> {target}")
                problems += 1
    for doc in out.rglob("*.html"):
        if not doc.read_text(encoding="utf-8").lstrip().startswith("<!doctype html>"):
            print(f"bad doctype: {doc.relative_to(out)}")
            problems += 1
    print("links ok" if not problems else f"{problems} problem(s)")
    return 1 if problems else 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Build the OC archive.")
    ap.add_argument("--out", default=str(HERE / "public"), help="output directory")
    ap.add_argument("--check", action="store_true", help="verify local links afterwards")
    args = ap.parse_args()
    out = Path(args.out).resolve()
    build(out)
    return check(out) if args.check else 0


if __name__ == "__main__":
    sys.exit(main())
