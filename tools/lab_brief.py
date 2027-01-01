#!/usr/bin/env python3
"""lab-brief: renders a scenario brief (org-mode subset) to a static HTML page at build time.

  lab_brief.py --render brief.org out.html                    the brief alone
  lab_brief.py --portal brief.org out.html --siem-port 5000   tabbed page: Brief and SIEM
                                                              (add --no-siem for a Brief-only page,
                                                              --answers answers.json for the form,
                                                              --practice to test rules, see practice.py)

nginx serves the result (modules/platform/brief.nix); nothing here runs on the host. The form's
answers are checked there by answer_check.py: this file must never put them in the page.

Supported org subset: #+TITLE, * headings, - lists, 1. lists, | tables, #+begin_src blocks,
=code=, ~code~, *bold*, http links. Everything is HTML-escaped first.
"""
import argparse
import html
import json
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
    "background:var(--bg);border-bottom:1px solid var(--line);position:sticky;top:0;z-index:1}"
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


FORM_CSS = (
    "fieldset{border:1px solid var(--line);border-radius:6px;background:var(--card);"
    "margin:1rem 0;padding:.8rem 1rem 1rem;min-width:0}"
    # Floated, so a long question wraps inside the box instead of across its border.
    "legend{float:left;width:100%;padding:0 0 .5rem;font-weight:600}legend+.arow{clear:both}"
    ".arow{display:flex;flex-wrap:wrap;gap:.6rem;align-items:end;margin-top:.6rem}"
    ".arow label{flex:1 1 12rem;color:var(--muted);font-size:.9rem}"
    "input,select,#answers button{font:inherit;color:var(--text);background:var(--bg);"
    "border:1px solid var(--line2);border-radius:6px;padding:.4rem .6rem}"
    "input,select{display:block;box-sizing:border-box;width:100%;height:2.5rem;margin-top:.2rem}"
    "input::placeholder{color:var(--muted);opacity:.7}"
    "#answers button{cursor:pointer;padding:.45rem 1.2rem}#answers button:hover{border-color:var(--accent)}"
    "#answers :focus-visible{outline:2px solid var(--accent);outline-offset:1px}"
    ".res{flex:0 0 7.5rem;line-height:2.5rem;color:var(--muted)}"
    ".res.right{color:#4cc38a}.res.wrong{color:#ff6b6b}"
    "#total{margin-left:1rem;color:var(--muted)}"
    # On a phone: one field per line, all the same width, the verdict under them.
    "@media(max-width:36rem){.arow label,.res{flex:1 1 100%}.res{line-height:1.5}.res:empty{display:none}"
    ".arow+.arow{margin-top:1rem;padding-top:.8rem;border-top:1px solid var(--line)}}"
)

# Sends what was typed to answer_check.py and shows its verdict per row. What was typed is
# kept in this browser only, so a reload does not lose it.
FORM_JS = """(function(){
var f=document.getElementById("answers"),total=document.getElementById("total"),
  key="answers:"+document.title,
  words={right:"\u2713 Right",wrong:"\u2717 Not right",repeat:"Already given",incomplete:"Fill in both",empty:""};
function rows(){return [].map.call(f.querySelectorAll("fieldset"),function(s){
  return [].slice.call(s.querySelectorAll(".arow"));});}
function inputs(r){return [].slice.call(r.querySelectorAll("input,select"));}
function values(){return rows().map(function(q){return q.map(function(r){
  return inputs(r).map(function(i){return i.value;});});});}
function mark(r,v){var o=r.querySelector(".res");o.textContent=words[v]||"";o.className="res "+v;}
try{(JSON.parse(localStorage.getItem(key))||[]).forEach(function(q,a){q.forEach(function(r,b){
  r.forEach(function(v,c){inputs(rows()[a][b])[c].value=v;});});});}catch(e){}
f.addEventListener("input",function(ev){
  mark(ev.target.closest(".arow"),"empty");total.textContent="";
  try{localStorage.setItem(key,JSON.stringify(values()));}catch(e){}
});
f.addEventListener("submit",function(ev){
  ev.preventDefault();total.textContent="Checking...";
  fetch("api/check",{method:"POST",headers:{"Content-Type":"application/json"},
    body:JSON.stringify({answers:values()})}).then(function(r){
    if(r.status===429)throw new Error("Too many checks, wait a minute.");
    if(r.status===503)throw new Error("The lab has not started yet.");
    if(!r.ok)throw new Error("Could not check the answers.");
    return r.json();
  }).then(function(j){
    var good=0,all=0;
    rows().forEach(function(q,a){q.forEach(function(r,b){
      var v=j.results[a][b];mark(r,v);all++;if(v==="right")good++;});});
    total.textContent=good+" of "+all+" right";
  }).catch(function(e){total.textContent=e instanceof TypeError?"The lab does not answer.":e.message;});
});
})();"""


def answer_form(spec):
    """The form for answers.json. Reads only what a player may see, never "accept"."""
    out = ['<h2>Check your answers</h2><p>Fill in what you have; the rest can wait. '
           'Two fields on a line are only right together.</p><form id="answers" autocomplete="off">']
    for c in spec["checks"]:
        out.append("<fieldset><legend>%s</legend>" % html.escape(c["prompt"]))
        for n in range(c["rows"]):
            out.append('<div class="arow">')
            for f in c["fields"]:
                out.append("<label>%s" % html.escape(f["label"]))
                if "options" in f:
                    out.append('<select><option value="">Choose...</option>%s</select>' % "".join(
                        "<option>%s</option>" % html.escape(o) for o in f["options"]))
                else:
                    out.append('<input maxlength="300" spellcheck="false" autocapitalize="off" placeholder="%s">'
                               % html.escape(f.get("placeholder", "")))
                out.append("</label>")
            out.append('<span class="res" role="status"></span></div>')
        out.append("</fieldset>")
    out.append('<button>Check</button><span id="total" role="status"></span></form>')
    if spec.get("unchecked"):
        out.append("<p>%s</p>" % html.escape(spec["unchecked"]))
    return "".join(out)


RULE_CSS = (
    "#rule textarea{font:.92em/1.5 ui-monospace,monospace;color:var(--text);background:var(--bg);"
    "border:1px solid var(--line2);border-radius:6px;padding:.5rem .6rem;display:block;"
    "box-sizing:border-box;width:100%;min-height:7rem;margin-top:.2rem;resize:vertical}"
    "#rule label{color:var(--muted);font-size:.9rem}"
    "#rule input{font:inherit;color:var(--text);background:var(--bg);border:1px solid var(--line2);"
    "border-radius:6px;padding:.4rem .6rem;display:block;box-sizing:border-box;width:100%;margin-top:.2rem}"
    ".two{display:flex;gap:.6rem;margin:.6rem 0 1rem}.two label{flex:1}"
    "#rule input[type=file]{padding:.35rem}#files{margin:.3rem 0 .8rem;color:var(--muted);font-size:.9rem}"
    "#rule button,#result button{font:inherit;color:var(--text);background:var(--bg);"
    "border:1px solid var(--line2);border-radius:6px;padding:.45rem 1.2rem;margin:0 .6rem .4rem 0;cursor:pointer}"
    "#rule button:hover,#result button:hover{border-color:var(--accent)}"
    "#rule :focus-visible,#result :focus-visible{outline:2px solid var(--accent);outline-offset:1px}"
    "#rulestate{color:var(--muted)}.caught{color:#4cc38a}.buried{color:#e6b450}.missed{color:#ff6b6b}"
    "#result td.caught,#result td.buried,#result td.missed{white-space:nowrap}"
    "#result h3{font-size:1rem;margin:1.4rem 0 .5rem}#result h4{margin:.8rem 0 .3rem}"
    "#result pre{font-size:.85em;white-space:pre-wrap;overflow-wrap:anywhere}"
    "#result summary{cursor:pointer;margin:.6rem 0}"
)

RULE_FORM = (
    '<h2>Test your rules</h2><p>Runs your rules on random practice labs: the same kind of company, with other '
    'attacks, machines and names than here. It uses the same code as the SIEM. The lab you are working in is not '
    'touched, and nothing here is about it.</p>'
    '<form id="rule"><label>Rule files (.toml), as many as you like<input type="file" name="files" accept=".toml" multiple>'
    '</label><p id="files"></p>'
    '<label>Or a query<textarea name="query" maxlength="4000" spellcheck="false" autocapitalize="off" '
    'placeholder="As in the rule form of the SIEM"></textarea></label><div class="two">'
    '<label>Run every<input name="interval" value="5m" maxlength="8" autocomplete="off"></label>'
    '<label>Look back<input name="window" placeholder="same as run every" maxlength="8" autocomplete="off"></label></div>'
    '<button>Test</button><button type="button" id="newlabs">New practice labs</button>'
    '<span id="rulestate" role="status"></span></form><div id="result"></div>'
)

# Everything from the service goes in with textContent: events hold whatever an attacker typed.
# The files and the query stay in this browser, so a reload does not lose them.
RULE_JS = """(function(){
var f=document.getElementById("rule"),state=document.getElementById("rulestate"),out=document.getElementById("result"),
  list=document.getElementById("files"),key="rule:"+document.title,fields=["query","interval","window"],files=[],busy=false,
  words={caught:"\\u2713 Caught",buried:"~ Buried",missed:"\\u2717 Missed"},
  making="Making new practice labs, this takes a minute...";
function el(tag,text,cls){var e=document.createElement(tag);if(text!=null)e.textContent=text;if(cls)e.className=cls;return e;}
function add(p){for(var i=1;i<arguments.length;i++)p.appendChild(arguments[i]);return p;}
function button(text,run){var b=el("button",text);b.type="button";b.addEventListener("click",function(){run(b);});return b;}
function ask(path,body){return fetch(path,{method:"POST",headers:{"Content-Type":"application/json"},
  body:JSON.stringify(body)}).then(function(r){
    if(r.status===429)throw new Error("Too many tests, wait a minute.");
    if(r.status===413)throw new Error("Too much text. Test fewer rules at once.");
    return r.json().catch(function(){throw new Error("Could not test the rules.");}).then(function(j){
      if(!r.ok)throw new Error(j.error||"Could not test the rules.");return j;});});}
function fail(e){busy=false;state.textContent=e instanceof TypeError?"The lab does not answer.":e.message;}
function values(){var v={};fields.forEach(function(n){v[n]=f.elements[n].value.trim();});return v;}
function rules(){var v=values();return {files:files,rules:v.query?[{name:"",query:v.query,interval:v.interval,window:v.window}]:[]};}
function save(){try{localStorage.setItem(key,JSON.stringify({form:values(),files:files}));}catch(e){}}
function listed(){list.textContent="";if(files.length)add(list,el("span",files.map(function(x){return x.name;}).join(", ")+" "),
  button("Remove",function(){files=[];f.elements.files.value="";save();listed();}));}
try{var old=JSON.parse(localStorage.getItem(key))||{};fields.forEach(function(n){
  if(old.form&&old.form[n]!=null)f.elements[n].value=old.form[n];});files=old.files||[];}catch(e){}
listed();
f.elements.files.addEventListener("change",function(){
  Promise.all([].map.call(this.files,function(x){return x.text().then(function(t){return {name:x.name,text:t};});}))
    .then(function(got){files=got;save();listed();}).catch(function(){state.textContent="Could not read the files.";});});
f.addEventListener("input",save);
function event(e){return el("pre",JSON.stringify(e,null,1));}
function test(tries){
  busy=true;state.textContent=tries?making:"Testing...";
  ask("api/rule",rules()).then(function(j){
    if(j.making){if(tries>60)throw new Error("Making the labs takes too long.");
      state.textContent=making;return setTimeout(function(){test(tries+1);},5000);}
    busy=false;state.textContent="";show(j);
  }).catch(fail);
}
function row(cells,tag){var r=el("tr");cells.forEach(function(c){
  add(r,c instanceof Node?c:el(tag||"td",String(c)));});return r;}
function show(j){
  out.textContent="";
  var missed=[],t=add(el("table"),row(["Practice lab","Attack","Result","Caught by"],"th"));
  j.labs.forEach(function(attacks,i){
    if(!attacks.length)add(t,row([i+1,"No attack in this lab","",""]));
    attacks.forEach(function(a,k){
      add(t,row([k?"":i+1,a.name,el("td",words[a.result],a.result),a.rules.join(", ")]));
      if(a.result!=="caught")missed.push([i+1,k+1,a.name]);});});
  add(out,el("h3","What was caught"),t,el("p","Caught: an alert that is mostly about this attack. Buried: it is in an alert, but among more normal events, so easily overlooked."));
  if(missed.length){
    var d=add(el("details"),el("summary","Show what was missed (spoilers)"),
      el("p","The lab you are working in can have the same kinds of attack, so this can show what to look for there."));
    missed.forEach(function(m){add(d,button("Lab "+m[0]+", "+m[2],function(b){
      ask("api/rule/missed",{set:j.set,lab:m[0],attack:m[1]}).then(function(x){
        var box=add(el("div"),el("h4","Lab "+m[0]+", "+m[2]+": "+x.title.replace(m[2]+": ","")),
          el("p",x.count+" events between "+x.first+" and "+x.last+" (UTC). The first of each log source:"));
        x.events.forEach(function(e){add(box,el("p",e.at+", "+e.source),event(e.event));});
        b.replaceWith(box);}).catch(fail);}));});
    add(out,d);
  }
  t=add(el("table"),row(["Rule","Right","Buried","False alarms"],"th"));
  j.rules.forEach(function(r){
    function sum(k){return r.error?"":r.alerts.reduce(function(n,a){return n+a[k];},0);}
    add(t,row([r.name,sum("right"),sum("buried"),sum("false")]));});
  add(out,el("h3","Alerts per rule, all labs together"),t);
  j.rules.forEach(function(r){
    if(r.error||r.note)add(out,el("p",r.name+": "+(r.error||r.note),r.error?"missed":"buried"));
    [["right","alerts on an attack"],["buried","alerts where an attack is buried"],["false","false alarms"]].forEach(function(k){
      var x=r.examples[k[0]];if(!x||!x.length)return;
      var d=add(el("details"),el("summary",r.name+": "+k[1]+" (the first "+x.length+")"));
      x.forEach(function(a){add(d,el("p","Lab "+a.lab+", "+a.at+": "+a.summary));if(a.event)add(d,event(a.event));});
      add(out,d);});});
}
f.addEventListener("submit",function(ev){ev.preventDefault();if(!busy)test(0);});
document.getElementById("newlabs").addEventListener("click",function(){
  if(busy)return;busy=true;var r=rules();
  ask("api/rule/new",{}).then(function(){out.textContent="";
    if(r.rules.length||r.files.length)return test(1);
    busy=false;state.textContent="Making new practice labs, this takes a minute.";}).catch(fail);});
})();"""


def portal(text, siem_port=None, answers=None, practice=False):
    """Tabbed page: the brief, with a form when answers (answers.json) is given and one to test
    rules with practice, and the SIEM in a frame when siem_port is given."""
    title, body = fragment(text)
    css, js = CSS + PORTAL_CSS, PORTAL_JS
    if answers:
        body += answer_form(answers)
        css, js = css + FORM_CSS, js + FORM_JS
    if practice:
        body += RULE_FORM
        css, js = css + RULE_CSS, js + RULE_JS
    nav = '<a id="t-brief" href="#brief">Brief</a>'
    frame = ""
    if siem_port:
        nav += '<a id="t-siem" href="#siem">SIEM</a>'
        frame = '<iframe id="siem" title="Mini SIEM" data-port="%d"></iframe>' % siem_port
    return ("%s<title>%s</title><style>%s</style></head><body class=\"tab-brief\">"
            "<header class=\"bar\"><span class=\"logo\"></span><b>Lab</b><nav>%s</nav></header>"
            "<main><h1>%s</h1>%s</main>%s<script>%s</script></body></html>"
            % (HEAD, html.escape(title), css, nav, html.escape(title), body, frame, js))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--render", nargs=2, metavar=("ORG", "HTML"))
    ap.add_argument("--portal", nargs=2, metavar=("ORG", "HTML"))
    ap.add_argument("--siem-port", type=int, default=5000)
    ap.add_argument("--no-siem", action="store_true")
    ap.add_argument("--answers", metavar="JSON")
    ap.add_argument("--practice", action="store_true")
    a = ap.parse_args()
    if a.render:
        src, dst, build = a.render[0], a.render[1], render
    elif a.portal:
        src, dst = a.portal
        port = None if a.no_siem else a.siem_port
        answers = None
        if a.answers:
            with open(a.answers) as f:
                answers = json.load(f)
        build = lambda text: portal(text, port, answers, a.practice)
    else:
        ap.error("--render or --portal is required")
    with open(src) as f:
        page = build(f.read())
    with open(dst, "w") as f:
        f.write(page)


if __name__ == "__main__":
    main()
