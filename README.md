# AI Visibility Audit MCP

[![Glama](https://img.shields.io/badge/Glama-MCP%20server-blue)](https://glama.ai/mcp/servers/kshnice7-hue/ai-visibility-audit-mcp) [![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

Is your website ready to be found and cited by AI search — ChatGPT Search,
Perplexity, Claude, Google AI Overviews? This MCP server audits the technical
signals those systems rely on, from inside your AI agent. No API key.

## Tools

| Tool | What it does |
|---|---|
| `audit_ai_visibility` | Full audit, 0–100 readiness score with prioritized fixes |
| `check_ai_crawlers` | robots.txt rules for 14 AI crawlers (search vs training) |
| `audit_structured_data` | JSON-LD types, parse errors, missing recommended fields |
| `generate_llms_txt` | Generate a spec-shaped `/llms.txt` for your site |
| `validate_llms_txt` | Validate an existing `/llms.txt` by URL or content |
| `compare_ai_visibility` | Rank up to 5 sites (you vs competitors) |

The score covers AI search-crawler access (25), llms.txt (15), structured
data (20), meta basics (20), sitemap (10) and content structure (10).

## Install

Requires Python 3.9+. No dependencies.

```json
{
  "mcpServers": {
    "ai-visibility-audit": {
      "command": "python3",
      "args": ["/path/to/ai-visibility-audit-mcp/server.py"]
    }
  }
}
```

Then ask your agent: *"Audit https://example.com for AI visibility and list
the fixes by priority."*

## Honest scope

This checks technical readiness signals only. No tool can guarantee that an
AI system will cite your site. `llms.txt` is a proposal (llmstxt.org), not a
standard, and support varies by AI system. Blocking training crawlers
(GPTBot, ClaudeBot, CCBot…) is reported separately from blocking search
crawlers (OAI-SearchBot, Claude-SearchBot, PerplexityBot…), because only the
latter directly affects AI-search visibility.

## Security

Outbound fetches refuse private/loopback/link-local targets (SSRF guard),
only allow http(s), cap response size at 2 MB and time out at 10 s.

## License

MIT

## More from the same toolbox

- [Plugin Preflight](https://github.com/kshnice7-hue/plugin-preflight-mcp) — audit MCP servers and plugins before you install them
- [GroundTruth](https://github.com/kshnice7-hue/groundtruth-mcp) — verify package versions, URLs, DNS, and time instead of guessing
- [AI Visibility Audit](https://github.com/kshnice7-hue/ai-visibility-audit-mcp) — is your site ready to be cited by AI search?
