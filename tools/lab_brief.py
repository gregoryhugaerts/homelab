#!/usr/bin/env python3
"""lab-brief: renders a scenario brief (org-mode subset) to a static HTML page at build time.

  lab_brief.py --render brief.org out.html                    the brief alone
  lab_brief.py --portal brief.org out.html --siem-port 5000   tabbed page: Brief and SIEM
                                                              (add --no-siem for a Brief-only page)

nginx serves the result (modules/platform/brief.nix); nothing here runs on the host.

Supported org subset: #+TITLE, * headings, - lists, 1. lists, | tables, #+begin_src blocks,
=code=, ~code~, *bold*, http links. Everything is HTML-escaped first.
"""
import argparse
import html
import re

# Colours sampled from the Mini SIEM login page, so the brief looks like the tool it describes.
# Always dark, like the SIEM. No light variant on purpose.
CSS = (
    ":root{color-scheme:dark;--bg:#0e1116;--card:#151a21;--line:#262e3a;--line2:#364152;"
    "--text:#d7dee8;--muted:#8a96a8;--accent:#4fb3ff}"
    "body{font:16px/1.55 system-ui,-apple-system,'Segoe UI',Roboto,sans-serif;max-width:48rem;"
    "margin:0 auto;padding:1.5rem 1rem 3rem;background:var(--bg);color:var(--text)}"
    "h1{font-size:1.5rem;margin:0 0 1.2rem;padding-bottom:.9rem;border-bottom:1px solid var(--line)}"
    "h1::before{content:'';display:inline-block;width:.8rem;height:.8rem;margin-right:.6rem;"
    "border-radius:3px;background:var(--accent);box-shadow:0 0 .6rem var(--accent)}"
    "h2{font-size:1.15rem;margin-top:2rem;padding-bottom:.3rem;border-bottom:1px solid var(--line)}"
    "a{color:var(--accent)}b{color:var(--text)}"
    "table{border-collapse:collapse;display:block;overflow-x:auto;max-width:100%}"
    "td,th{border:1px solid var(--line2);padding:.3rem .6rem;text-align:left}"
    "th{background:var(--card);color:var(--muted);font-weight:600}"
    "code,pre{background:var(--card);border:1px solid var(--line);border-radius:4px}"
    "code{padding:.05rem .3rem;font-size:.92em}pre{padding:.7rem;overflow:auto}"
    "li{margin:.2rem 0}"
)


def inline(s):
    s = html.escape(s, quote=False)
    # Org verbatim: =text=. The closing = must follow a non-space and end the word, so
    # queries such as =source = "x" and data.y = 1= stay one code span.
    s = re.sub(r"(?<![\w=])=(?=\S)(.+?)(?<=\S)=(?![\w=])", r"<code>\1</code>", s)
    s = re.sub(r"~([^~\n]+)~", r"<code>\1</code>", s)
    s = re.sub(r"(?<![\w*])\*([^*\n]+)\*(?![\w*])", r"<b>\1</b>", s)
    s = re.sub(r"(?<![\"'>=])(https?://[^\s<)]+[^\s<).,;])", r'<a href="\1">\1</a>', s)
    return s


def fragment(text):
    """Returns (title, html) for the org text, without the page around it."""
    title = "Lab brief"
    out, i, lines = [], 0, text.splitlines()
    while i < len(lines):
        line = lines[i]
        m = re.match(r"#\+title:\s*(.*)", line, re.I)
        if m:
            title = m.group(1)
            i += 1
        elif re.match(r"#\+begin_src", line, re.I):
            i += 1
            block = []
            while i < len(lines) and not re.match(r"#\+end_src", lines[i], re.I):
                block.append(lines[i])
                i += 1
            i += 1
            out.append("<pre>%s</pre>" % html.escape("\n".join(block)))
        elif line.startswith("#+"):
            i += 1
        elif re.match(r"\*+ ", line):
            level = len(line) - len(line.lstrip("*"))
            out.append("<h%d>%s</h%d>" % (level + 1, inline(line.lstrip("* ")), level + 1))
            i += 1
        elif line.startswith("|"):
            rows = []
            while i < len(lines) and lines[i].startswith("|"):
                if not re.match(r"\|[-+]+\|?$", lines[i]):
                    rows.append([c.strip() for c in lines[i].strip().strip("|").split("|")])
                i += 1
            t = ["<table>"]
            for n, r in enumerate(rows):
                tag = "th" if n == 0 else "td"
                t.append("<tr>%s</tr>" % "".join("<%s>%s</%s>" % (tag, inline(c), tag) for c in r))
            out.append("".join(t) + "</table>")
        elif re.match(r"(- |\d+\. )", line):
            ordered = line[0].isdigit()
            items = []
            kind = r"\d+\. " if ordered else "- "
            while i < len(lines) and re.match(kind, lines[i]):
                items.append("<li>%s</li>" % inline(re.sub(r"^(- |\d+\. )", "", lines[i])))
                i += 1
            tag = "ol" if ordered else "ul"
            out.append("<%s>%s</%s>" % (tag, "".join(items), tag))
        elif line.strip():
            para = []
            while i < len(lines) and lines[i].strip() and not re.match(r"(\*+ |\||- |\d+\. |#\+)", lines[i]):
                para.append(lines[i])
                i += 1
            if not para:  # a line that starts like a block but is not one
                para = [lines[i]]
                i += 1
            out.append("<p>%s</p>" % inline(" ".join(para)))
        else:
            i += 1
    return title, "\n".join(out)


HEAD = ("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
        "<meta name=\"color-scheme\" content=\"dark\">")


def render(text):
    """The brief alone, as a complete page."""
    title, body = fragment(text)
    return ("%s<title>%s</title><style>%s</style></head><body><h1>%s</h1>%s</body></html>"
            % (HEAD, html.escape(title), CSS, html.escape(title), body))


PORTAL_CSS = (
    "body{max-width:none;padding:0}"
    ".bar{display:flex;align-items:center;gap:1.2rem;height:3.2rem;padding:0 1rem;"
    "background:var(--bg);border-bottom:1px solid var(--line);position:sticky;top:0}"
    ".logo{width:.8rem;height:.8rem;border-radius:3px;background:var(--accent);"
    "box-shadow:0 0 .6rem var(--accent)}"
    ".bar b{font-size:1.05rem}.bar nav{display:flex;gap:.3rem;margin-left:auto}"
    ".bar nav a{color:var(--muted);text-decoration:none;padding:.35rem .9rem;border-radius:6px;"
    "border:1px solid transparent}"
    "body.tab-brief #t-brief,body.tab-siem #t-siem{color:var(--text);background:var(--card);"
    "border-color:var(--line2)}"
    "main{max-width:48rem;margin:0 auto;padding:1.5rem 1rem 3rem}"
    "main h1{font-size:1.5rem}main h1::before{display:none}"
    "body.tab-siem main{display:none}"
    "#siem{display:none;width:100%;height:calc(100vh - 3.3rem);border:0;background:var(--bg)}"
    "body.tab-siem #siem{display:block}"
)

# Opens the SIEM tab on the same host name, other port, so it works over Tailscale or any
# address the guest used to reach this page. The frame loads on first use.
PORTAL_JS = """(function(){
var f=document.getElementById("siem"),loaded=false;
function show(){
  var siem=location.hash==="#siem"&&f.dataset.port;
  document.body.className=siem?"tab-siem":"tab-brief";
  if(siem&&!loaded){var h=location.hostname;if(h.indexOf(":")>=0)h="["+h+"]";
    f.src=location.protocol+"//"+h+":"+f.dataset.port+"/";loaded=true;}
}
addEventListener("hashchange",show);show();
})();"""


def portal(text, siem_port=None):
    """Tabbed page: the brief, and the SIEM in a frame (when siem_port is given)."""
    title, body = fragment(text)
    nav = '<a id="t-brief" href="#brief">Brief</a>'
    frame = ""
    if siem_port:
        nav += '<a id="t-siem" href="#siem">SIEM</a>'
        frame = '<iframe id="siem" title="Mini SIEM" data-port="%d"></iframe>' % siem_port
    return ("%s<title>%s</title><style>%s%s</style></head><body class=\"tab-brief\">"
            "<header class=\"bar\"><span class=\"logo\"></span><b>Lab</b><nav>%s</nav></header>"
            "<main><h1>%s</h1>%s</main>%s<script>%s</script></body></html>"
            % (HEAD, html.escape(title), CSS, PORTAL_CSS, nav, html.escape(title), body,
               frame, PORTAL_JS))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--render", nargs=2, metavar=("ORG", "HTML"))
    ap.add_argument("--portal", nargs=2, metavar=("ORG", "HTML"))
    ap.add_argument("--siem-port", type=int, default=5000)
    ap.add_argument("--no-siem", action="store_true")
    a = ap.parse_args()
    if a.render:
        src, dst, build = a.render[0], a.render[1], render
    elif a.portal:
        src, dst = a.portal
        port = None if a.no_siem else a.siem_port
        build = lambda text: portal(text, port)
    else:
        ap.error("--render or --portal is required")
    with open(src) as f:
        page = build(f.read())
    with open(dst, "w") as f:
        f.write(page)


if __name__ == "__main__":
    main()
