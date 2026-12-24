import json, subprocess, sys
import server as s

def test_robots_blocking():
    txt = "User-agent: GPTBot\nDisallow: /\n\nUser-agent: OAI-SearchBot\nAllow: /\n\nUser-agent: *\nDisallow: /admin/\n"
    g = s.parse_robots(txt)
    assert s.robots_allows(g, "GPTBot") is False
    assert s.robots_allows(g, "OAI-SearchBot") is True
    assert s.robots_allows(g, "PerplexityBot") is True  # falls back to *
    assert s.robots_allows(g, "PerplexityBot", "/admin/x") is False

def test_robots_longest_match():
    txt = "User-agent: *\nDisallow: /\nAllow: /$\n"
    g = s.parse_robots(txt)
    assert s.robots_allows(g, "ClaudeBot", "/") is True
    assert s.robots_allows(g, "ClaudeBot", "/page") is False

def test_parse_page_and_json_ld():
    html = """<html lang="en"><head><title>Acme</title>
    <meta name="description" content="Widgets">
    <link rel="canonical" href="https://acme.example/">
    <meta property="og:title" content="Acme">
    <script type="application/ld+json">{"@type":"Organization","name":"Acme","url":"https://acme.example"}</script>
    <script type="application/ld+json">{bad json</script></head>
    <body><h1>Acme</h1><h2>A</h2><h2>B</h2><p>hello world</p></body></html>"""
    p = s.parse_page(html)
    assert p["title"] == "Acme" and p["lang"] == "en" and p["h1_count"] == 1
    sd = s.analyze_json_ld(p["json_ld_blocks"])
    assert sd["types"] == ["Organization"]
    assert sd["parse_errors"]
    assert "logo" in sd["missing_recommended_fields"]["Organization"]

def test_llms_generate_and_validate():
    out = s.generate_llms_txt("Acme", "Widget maker.",
        [{"title": "Docs", "url": "https://acme.example/docs", "description": "Guides"}])
    assert out["validation"]["valid_shape"], out
    assert "- [Docs](https://acme.example/docs): Guides" in out["content"]
    bad = s.validate_llms_content("<html>404</html>")
    assert not bad["valid_shape"] and bad["issues"]

def test_ssrf_guard():
    for url in ("http://127.0.0.1/", "http://localhost/admin", "file:///etc/passwd"):
        try:
            s._guard(url); assert False, url
        except ValueError:
            pass

def test_stdio_roundtrip():
    reqs = "\n".join(json.dumps(r) for r in [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
            "name": "generate_llms_txt", "arguments": {
                "site_name": "Acme", "summary": "Widgets.",
                "pages": [{"title": "Home", "url": "https://acme.example/"}]}}}]) + "\n"
    out = subprocess.run([sys.executable, "server.py"], input=reqs,
                         capture_output=True, text=True, timeout=30)
    lines = [json.loads(l) for l in out.stdout.strip().splitlines()]
    assert lines[0]["result"]["serverInfo"]["name"] == "ai-visibility-audit"
    assert len(lines[1]["result"]["tools"]) == 6
    assert "Acme" in lines[2]["result"]["content"][0]["text"]

if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_"):
            fn(); print("ok", name)
    print("all tests passed")
