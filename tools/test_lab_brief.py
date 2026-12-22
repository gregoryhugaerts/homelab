#!/usr/bin/env python3
"""Tests for lab_brief.py. Run: python3 tools/test_lab_brief.py"""
import os
import re
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lab_brief

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class Render(unittest.TestCase):
    def test_escapes_html(self):
        h = lab_brief.render("#+TITLE: T <b>\n* H <script>alert(1)</script>\ntext <img src=x onerror=y> and =<i>=\n")
        self.assertNotIn("<script>", h)
        self.assertNotIn("<img", h)
        self.assertIn("&lt;script&gt;", h)
        self.assertIn("<title>T &lt;b&gt;</title>", h)

    def test_structure(self):
        h = lab_brief.render("* A\n- one\n- two\n1. x\n2. y\n| a | b |\n|---+---|\n| 1 | 2 |\n#+begin_src sh\nls <x>\n#+end_src\n")
        for want in ["<ul><li>one</li><li>two</li></ul>", "<ol><li>x</li><li>y</li></ol>",
                     "<th>a</th>", "<td>2</td>", "<pre>ls &lt;x&gt;</pre>"]:
            self.assertIn(want, h)
        self.assertNotIn("---", h)

    def test_real_briefs_have_no_spoilers(self):
        for s in ["beaconing", "win-lateral"]:
            text = open(os.path.join(ROOT, "scenarios", s, "brief.org")).read()
            h = lab_brief.render(text)
            self.assertIn("<h2>Questions to answer</h2>", h)
            for bad in ["Answer key", "spoiler", "203.0.113", "cdn-sync", "update-srv", "d3f81c2a",
                        "MiniDump", "svc-sync", "lab-beacon-detect", "192.168", "tailscale.net"]:
                self.assertNotIn(bad.lower(), h.lower(), (s, bad))


class Theme(unittest.TestCase):
    def test_always_dark(self):
        h = lab_brief.render("* A\ntext\n")
        self.assertIn("--bg:#0e1116", h)          # SIEM background
        self.assertIn("--accent:#4fb3ff", h)      # SIEM accent
        self.assertNotIn("prefers-color-scheme", h)       # always dark
        self.assertIn('name="color-scheme" content="dark"', h)
        self.assertNotIn("http", h.split("<style>")[1].split("</style>")[0])  # no external assets


class Inline(unittest.TestCase):
    def test_query_with_equals_signs_is_one_code_span(self):
        h = lab_brief.render('* A\n- =source = "lab-x" and data.client = 10.30.1.102 and data.method = "GET"=\n')
        self.assertEqual(h.count("<code>"), 1)
        self.assertIn('<code>source = "lab-x" and data.client = 10.30.1.102 and data.method = "GET"</code>'.replace('"', '"'), h.replace("&quot;", '"').replace("&#x27;", "'"))

    def test_simple_spans_still_work(self):
        h = lab_brief.render("* A\n=in=, =not= and =lab-bcn-= with =CONNECT= done. a=b stays.\n")
        self.assertEqual(h.count("<code>"), 4)
        self.assertIn("a=b stays", h)

    def test_all_real_brief_searches_render_whole(self):
        for sc in ["beaconing", "win-lateral"]:
            text = open(os.path.join(ROOT, "scenarios", sc, "brief.org")).read()
            h = lab_brief.render(text)
            self.assertNotIn("=</li>", h)           # a stray closing = means a broken span
            self.assertNotIn("</code> &quot;", h)   # nor a quote left outside the code


class Portal(unittest.TestCase):
    ORG = "#+TITLE: Brief: x\n* Task\ndo <b>things</b>\n"

    def test_tabs_and_lazy_siem_frame(self):
        h = lab_brief.portal(self.ORG, 5000)
        self.assertIn('href="#brief"', h)
        self.assertIn('href="#siem"', h)
        self.assertIn('<iframe id="siem" title="Mini SIEM" data-port="5000"></iframe>', h)
        self.assertNotIn(" src=", h)               # the frame has no address until the tab opens
        self.assertIn("&lt;b&gt;things&lt;/b&gt;", h)  # brief text stays escaped
        self.assertIn("--bg:#0e1116", h)

    def test_siem_port_is_only_a_number_in_the_page(self):
        h = lab_brief.portal(self.ORG, 5000)
        self.assertEqual(re.findall(r"https?://[^\s\"'<>]+", h.split("<script>")[1]), [])
        self.assertNotIn("10.77", h)                # the container address never reaches the browser

    def test_brief_only_portal_has_no_siem_tab(self):
        h = lab_brief.portal(self.ORG, None)
        self.assertNotIn('href="#siem"', h)
        self.assertNotIn("<iframe", h)

    def test_cli_writes_files(self):
        d = tempfile.mkdtemp()
        org = os.path.join(d, "b.org")
        open(org, "w").write(self.ORG)
        tool = os.path.join(ROOT, "tools", "lab_brief.py")
        for flag, extra in [("--render", []), ("--portal", ["--siem-port", "5000"]), ("--portal", ["--no-siem"])]:
            out = os.path.join(d, "out.html")
            subprocess.run([sys.executable, tool, flag, org, out] + extra, check=True)
            self.assertIn("<title>Brief: x</title>", open(out).read())

    def test_real_briefs_render_as_portal(self):
        for s in ["beaconing", "win-lateral"]:
            text = open(os.path.join(ROOT, "scenarios", s, "brief.org")).read()
            h = lab_brief.portal(text, 5000)
            self.assertIn("<b>SIEM</b> tab", h)      # the connect text points at the tab
            self.assertNotIn("ssh -L", h)           # no tunnel instructions any more
            self.assertNotIn("10.77.0.40", h)


if __name__ == "__main__":
    unittest.main(verbosity=1)
