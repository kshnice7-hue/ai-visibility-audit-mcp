#!/usr/bin/env python3
"""AI Visibility Audit MCP server.

Audits whether a website is technically ready to be found and cited by AI
search systems (ChatGPT Search, Perplexity, Claude, Google AI Overviews):
AI-crawler access in robots.txt, /llms.txt, structured data (JSON-LD),
meta tags, sitemap and content structure. No API key. Python stdlib only.

Honest scope: this checks technical readiness signals. It cannot guarantee
that any AI system will cite a site; llms.txt is a proposal, not a standard.
"""
import ipaddress, json, re, socket, sys, time
import urllib.request, urllib.error
from urllib.parse import urlparse, urljoin

AI_CRAWLERS = {
    # search / citation crawlers (blocking these hurts AI-search visibility)
    "OAI-SearchBot": "search", "ChatGPT-User": "search",
    "Claude-SearchBot": "search", "Claude-User": "search",
    "PerplexityBot": "search", "Perplexity-User": "search",
    # training crawlers (blocking is a policy choice, reported separately)
    "GPTBot": "training", "ClaudeBot": "training", "CCBot": "training",
    "Google-Extended": "training", "Bytespider": "training",
    "anthropic-ai": "training", "Meta-ExternalAgent": "training",
    "Applebot-Extended": "training",
}
UA = "ai-visibility-audit-mcp/0.1 (+https://github.com/kshnice7-hue)"
MAX_BYTES = 2_000_000

TOOLS = [
 {"name": "audit_ai_visibility",
  "description": "Full AI-visibility readiness audit of a website: AI search crawler access, llms.txt, structured data, meta tags, sitemap, content structure. Returns a 0-100 score with prioritized fixes.",
  "inputSchema": {"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"]}},
 {"name": "check_ai_crawlers",
  "description": "Check robots.txt rules for AI crawlers (OAI-SearchBot, Claude-SearchBot, PerplexityBot, GPTBot, ClaudeBot, CCBot, Google-Extended and more): allowed or blocked for the homepage path.",
  "inputSchema": {"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"]}},
 {"name": "audit_structured_data",
  "description": "Extract and validate JSON-LD structured data on a page: schema types found, parse errors, and missing recommended fields for Organization/WebSite/Article/FAQPage/Product.",
  "inputSchema": {"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"]}},
 {"name": "generate_llms_txt",
  "description": "Generate a spec-shaped /llms.txt file (llmstxt.org proposal) from a site name, summary and key pages, ready to publish at the site root.",
  "inputSchema": {"type": "object", "properties": {
      "site_name": {"type": "string"}, "summary": {"type": "string"},
      "pages": {"type": "array", "items": {"type": "object", "properties": {
          "title": {"type": "string"}, "url": {"type": "string"},
          "description": {"type": "string"}}, "required": ["title", "url"]}},
      "section": {"type": "string", "default": "Key pages"}},
   "required": ["site_name", "summary", "pages"]}},
 {"name": "validate_llms_txt",
  "description": "Validate an /llms.txt file by URL or raw content against the llmstxt.org proposal shape (H1 title, blockquote summary, link sections).",
  "inputSchema": {"type": "object", "properties": {
      "url": {"type": "string"}, "content": {"type": "string"}}}},
 {"name": "compare_ai_visibility",
  "description": "Audit up to 5 sites and rank them by AI-visibility readiness score (e.g. you vs competitors).",
  "inputSchema": {"type": "object", "properties": {
      "urls": {"type": "array", "items": {"type": "string"}}}, "required": ["urls"]}},
]

def _guard(url):
    p = urlparse(url if "://" in url else "https://" + url)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise ValueError("only http(s) URLs are allowed")
    try:
        infos = socket.getaddrinfo(p.hostname, None)
    except socket.gaierror as e:
        raise ValueError(f"DNS lookup failed for {p.hostname}: {e}")
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        # 198.18.0.0/15 is the benchmarking range, widely used as fake-IP by
        # local proxies; it is not a LAN address, so it is not blocked.
        if ip in ipaddress.ip_network("198.18.0.0/15"):
            continue
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
            raise ValueError("private/loopback addresses are blocked (SSRF guard)")
    return p.geturl()

def fetch(url, timeout=10):
    url = _guard(url)
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "*/*"})
    t0 = time.time()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read(MAX_BYTES + 1)[:MAX_BYTES]
            return {"status": r.status, "final_url": r.geturl(),
                    "content_type": r.headers.get("Content-Type", ""),
                    "body": body.decode("utf-8", "replace"),
                    "bytes": len(body), "ms": round((time.time() - t0) * 1000)}
    except urllib.error.HTTPError as e:
        body = e.read(MAX_BYTES) if e.fp else b""
        return {"status": e.code, "final_url": e.geturl(),
                "content_type": e.headers.get("Content-Type", "") if e.headers else "",
                "body": body.decode("utf-8", "replace"),
                "bytes": len(body), "ms": round((time.time() - t0) * 1000)}

def origin_of(url):
    p = urlparse(url if "://" in url else "https://" + url)
    return f"{p.scheme}://{p.netloc}"

# ---------- robots.txt ----------
def parse_robots(text):
    groups, agents, rules = [], [], []
    def flush():
        if agents:
            groups.append((list(agents), list(rules)))
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        key, val = [s.strip() for s in line.split(":", 1)]
        key = key.lower()
        if key == "user-agent":
            if rules:
                flush(); agents, rules = [], []
            agents.append(val.lower())
        elif key in ("allow", "disallow") and agents:
            rules.append((key, val))
        elif key == "sitemap":
            groups.append((["__sitemap__"], [("sitemap", val)]))
    flush()
    return groups

def robots_allows(groups, agent, path="/"):
    agent = agent.lower()
    applicable = [r for a, r in groups if agent in a] or \
                 [r for a, r in groups if "*" in a]
    best_len, allowed = -1, True
    for rules in applicable:
        for kind, pat in rules:
            if not pat:
                continue
            regex = "^" + re.escape(pat).replace(r"\*", ".*").replace(r"\$", "$")
            if re.match(regex, path) and len(pat) > best_len:
                best_len, allowed = len(pat), (kind == "allow")
    return allowed

def check_ai_crawlers(url):
    origin = origin_of(url)
    res = fetch(origin + "/robots.txt")
    if res["status"] >= 400 or "<html" in res["body"][:500].lower():
        return {"url": origin, "robots_txt": "missing or unreachable",
                "status": res["status"],
                "note": "No valid robots.txt: all crawlers are implicitly allowed (RFC 9309).",
                "crawlers": {b: {"role": r, "homepage": "allowed (implicit)"}
                             for b, r in AI_CRAWLERS.items()}}
    groups = parse_robots(res["body"])
    sitemaps = [v for a, r in groups if a == ["__sitemap__"] for _, v in r]
    crawlers = {}
    for bot, role in AI_CRAWLERS.items():
        crawlers[bot] = {"role": role,
                         "homepage": "allowed" if robots_allows(groups, bot) else "blocked"}
    blocked_search = [b for b, v in crawlers.items()
                      if v["role"] == "search" and v["homepage"] == "blocked"]
    return {"url": origin, "robots_txt": "found", "sitemaps_declared": sitemaps,
            "blocked_search_crawlers": blocked_search, "crawlers": crawlers}

# ---------- HTML / structured data ----------
def _meta(html, attr, name):
    m = re.search(rf'<meta[^>]+{attr}=["\']{re.escape(name)}["\'][^>]*>', html, re.I)
    if not m:
        m = re.search(rf'<meta[^>]+content=["\'][^"\']*["\'][^>]+{attr}=["\']{re.escape(name)}["\']', html, re.I)
    if not m:
        return None
    c = re.search(r'content=["\']([^"\']*)["\']', m.group(0), re.I)
    return c.group(1) if c else None

def parse_page(html):
    title = re.search(r"<title[^>]*>(.*?)</title>", html, re.I | re.S)
    canon = re.search(r'<link[^>]+rel=["\']canonical["\'][^>]*>', html, re.I)
    canon_href = None
    if canon:
        h = re.search(r'href=["\']([^"\']+)["\']', canon.group(0), re.I)
        canon_href = h.group(1) if h else None
    lang = re.search(r'<html[^>]+lang=["\']([^"\']+)["\']', html, re.I)
    text = re.sub(r"<(script|style)[^>]*>.*?</\1>", " ", html, flags=re.I | re.S)
    text = re.sub(r"<[^>]+>", " ", text)
    words = len(re.findall(r"\S+", text))
    return {
        "title": title.group(1).strip() if title else None,
        "meta_description": _meta(html, "name", "description"),
        "robots_meta": _meta(html, "name", "robots"),
        "og_title": _meta(html, "property", "og:title"),
        "og_description": _meta(html, "property", "og:description"),
        "canonical": canon_href,
        "lang": lang.group(1) if lang else None,
        "hreflang_count": len(re.findall(r'hreflang=', html, re.I)),
        "h1_count": len(re.findall(r"<h1[\s>]", html, re.I)),
        "h2_count": len(re.findall(r"<h2[\s>]", html, re.I)),
        "word_count": words,
        "json_ld_blocks": re.findall(
            r'<script[^>]+type=["\']application/ld\+json["\'][^>]*>(.*?)</script>',
            html, re.I | re.S),
    }

RECOMMENDED = {
    "Organization": ["name", "url", "logo", "sameAs"],
    "WebSite": ["name", "url"],
    "Article": ["headline", "author", "datePublished"],
    "BlogPosting": ["headline", "author", "datePublished"],
    "FAQPage": ["mainEntity"],
    "Product": ["name", "offers"],
    "LocalBusiness": ["name", "address", "telephone"],
    "Person": ["name"],
}

def analyze_json_ld(blocks):
    types, errors, missing = [], [], {}
    def walk(node):
        if isinstance(node, dict):
            t = node.get("@type")
            if isinstance(t, str):
                types.append(t)
                for f in RECOMMENDED.get(t, []):
                    if f not in node:
                        missing.setdefault(t, []).append(f)
            for v in node.values():
                walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)
    for i, b in enumerate(blocks):
        try:
            walk(json.loads(b))
        except json.JSONDecodeError as e:
            errors.append(f"block {i}: {e.msg}")
    return {"types": sorted(set(types)), "parse_errors": errors,
            "missing_recommended_fields": missing}

def audit_structured_data(url):
    res = fetch(url)
    page = parse_page(res["body"])
    out = analyze_json_ld(page["json_ld_blocks"])
    out.update({"url": res["final_url"], "status": res["status"],
                "blocks": len(page["json_ld_blocks"])})
    return out

# ---------- llms.txt ----------
def validate_llms_content(content):
    issues, lines = [], [l.rstrip() for l in content.splitlines()]
    nonempty = [l for l in lines if l.strip()]
    if not nonempty or not nonempty[0].startswith("# "):
        issues.append("missing H1 title as first line")
    if not any(l.startswith("> ") for l in lines[:10]):
        issues.append("missing blockquote summary after the title")
    links = re.findall(r"^- \[[^\]]+\]\((https?://[^)]+)\)", content, re.M)
    if not links:
        issues.append("no markdown link list items found")
    if "<html" in content[:500].lower():
        issues.append("looks like an HTML page (soft 404), not llms.txt")
    return {"valid_shape": not issues, "issues": issues,
            "link_count": len(links), "bytes": len(content.encode())}

def validate_llms_txt(url=None, content=None):
    if content is None:
        if not url:
            raise ValueError("provide url or content")
        target = url if url.rstrip("/").endswith("llms.txt") else origin_of(url) + "/llms.txt"
        res = fetch(target)
        if res["status"] >= 400:
            return {"url": target, "found": False, "status": res["status"]}
        content = res["body"]
        out = validate_llms_content(content)
        out.update({"url": res["final_url"], "found": True, "status": res["status"]})
        return out
    return validate_llms_content(content)

def generate_llms_txt(site_name, summary, pages, section="Key pages"):
    lines = [f"# {site_name}", "", f"> {summary}", "", f"## {section}", ""]
    for p in pages:
        desc = f": {p['description']}" if p.get("description") else ""
        lines.append(f"- [{p['title']}] ({p['url']}){desc}".replace("] (", "]("))
    content = "\n".join(lines) + "\n"
    return {"content": content, "validation": validate_llms_content(content),
            "publish_at": "/llms.txt (site root)",
            "note": "llms.txt is a proposal (llmstxt.org), not a standard; "
                    "adoption by AI systems varies and citation is not guaranteed."}

# ---------- full audit ----------
def audit_ai_visibility(url):
    origin = origin_of(url)
    home = fetch(url)
    page = parse_page(home["body"])
    crawlers = check_ai_crawlers(origin)
    llms = validate_llms_txt(url=origin)
    sd = analyze_json_ld(page["json_ld_blocks"])
    sitemap_status = None
    declared = crawlers.get("sitemaps_declared") or []
    sitemap_url = declared[0] if declared else origin + "/sitemap.xml"
    try:
        sitemap_status = fetch(sitemap_url)["status"]
    except Exception:
        sitemap_status = None

    score, fixes = 0, []
    # crawler access: 25 (search crawlers matter most)
    blocked = crawlers.get("blocked_search_crawlers", [])
    total_search = sum(1 for r in AI_CRAWLERS.values() if r == "search")
    score += round(25 * (total_search - len(blocked)) / total_search)
    if blocked:
        fixes.append(f"Unblock AI search crawlers in robots.txt: {', '.join(blocked)} "
                     "(these fetch pages for AI-search citations).")
    if page["robots_meta"] and "noindex" in page["robots_meta"].lower():
        fixes.append("Homepage has meta robots noindex — AI search cannot index it.")
    # llms.txt: 15
    if llms.get("found") and llms.get("valid_shape"):
        score += 15
    elif llms.get("found"):
        score += 7
        fixes.append("Fix /llms.txt shape: " + "; ".join(llms.get("issues", [])))
    else:
        fixes.append("Publish /llms.txt listing key pages (proposal, llmstxt.org).")
    # structured data: 20
    if sd["types"]:
        score += 14
        if not sd["parse_errors"]:
            score += 3
        if not sd["missing_recommended_fields"]:
            score += 3
        else:
            fixes.append("Add missing structured-data fields: " +
                         json.dumps(sd["missing_recommended_fields"]))
    else:
        fixes.append("Add JSON-LD structured data (Organization/WebSite at minimum, "
                     "FAQPage/Article where relevant).")
    if sd["parse_errors"]:
        fixes.append("Fix JSON-LD parse errors: " + "; ".join(sd["parse_errors"]))
    # meta basics: 20
    if page["title"]:
        score += 5
    else:
        fixes.append("Add a <title>.")
    if page["meta_description"]:
        score += 5
    else:
        fixes.append("Add a meta description (AI answers often reuse it).")
    if page["canonical"]:
        score += 4
    else:
        fixes.append("Add a canonical URL.")
    if page["og_title"] and page["og_description"]:
        score += 3
    else:
        fixes.append("Add Open Graph title/description.")
    if page["lang"]:
        score += 3
    else:
        fixes.append("Set <html lang>.")
    # sitemap: 10
    if sitemap_status == 200:
        score += 10
    else:
        fixes.append("Publish a sitemap.xml and declare it in robots.txt.")
    # content structure: 10
    if page["h1_count"] == 1:
        score += 4
    else:
        fixes.append(f"Use exactly one H1 (found {page['h1_count']}).")
    if page["h2_count"] >= 2:
        score += 3
    if page["word_count"] >= 300:
        score += 3
    else:
        fixes.append("Homepage text is thin (<300 words); AI systems cite "
                     "substantive, clearly structured content.")

    return {"url": home["final_url"], "status": home["status"],
            "score": min(score, 100), "response_ms": home["ms"],
            "blocked_search_crawlers": blocked,
            "llms_txt": {k: llms.get(k) for k in ("found", "valid_shape", "issues", "link_count")},
            "structured_data_types": sd["types"],
            "page": {k: page[k] for k in ("title", "meta_description", "canonical",
                     "lang", "h1_count", "h2_count", "word_count")},
            "sitemap_status": sitemap_status,
            "prioritized_fixes": fixes,
            "note": "Technical readiness only — no tool can guarantee AI citation."}

def compare_ai_visibility(urls):
    if not urls or len(urls) > 5:
        raise ValueError("provide 1-5 urls")
    results = []
    for u in urls:
        try:
            r = audit_ai_visibility(u)
            results.append({"url": r["url"], "score": r["score"],
                            "top_fixes": r["prioritized_fixes"][:3]})
        except Exception as e:
            results.append({"url": u, "error": str(e)})
    results.sort(key=lambda x: x.get("score", -1), reverse=True)
    return {"ranking": results}

def call(name, a):
    if name == "audit_ai_visibility":
        return audit_ai_visibility(a["url"])
    if name == "check_ai_crawlers":
        return check_ai_crawlers(a["url"])
    if name == "audit_structured_data":
        return audit_structured_data(a["url"])
    if name == "generate_llms_txt":
        return generate_llms_txt(a["site_name"], a["summary"], a["pages"],
                                 a.get("section", "Key pages"))
    if name == "validate_llms_txt":
        return validate_llms_txt(a.get("url"), a.get("content"))
    if name == "compare_ai_visibility":
        return compare_ai_visibility(a["urls"])
    raise ValueError(f"unknown tool {name}")

def handle(req):
    method, rid = req.get("method"), req.get("id")
    if method == "initialize":
        result = {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}},
                  "serverInfo": {"name": "ai-visibility-audit", "version": "0.1.0"},
                  "instructions": "Audit a site's technical readiness for AI search "
                                  "citation. Scores are readiness signals, not a "
                                  "guarantee of being cited."}
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call":
        p = req["params"]
        try:
            out = call(p["name"], p.get("arguments", {}))
            result = {"content": [{"type": "text",
                                   "text": json.dumps(out, ensure_ascii=False)}]}
        except Exception as e:
            result = {"content": [{"type": "text", "text": f"Error: {e}"}],
                      "isError": True}
    elif method == "ping":
        result = {}
    else:
        return {"jsonrpc": "2.0", "id": rid,
                "error": {"code": -32601, "message": "method not found"}}
    return {"jsonrpc": "2.0", "id": rid, "result": result}

if __name__ == "__main__":
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        req = json.loads(line)
        if "id" not in req:
            continue
        print(json.dumps(handle(req), ensure_ascii=False), flush=True)
