BLOCK_HTML = """<!DOCTYPE html>
<html lang="en"><head>
<meta charset="utf-8"/><meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>SOVA — request blocked</title>
<style>
  :root { --ink:#10140f; --paper:#e7efe4; --copper:#c45c26; --line:#2a3328; }
  html,body { margin:0; background:var(--ink); color:var(--paper); font-family:"IBM Plex Sans",Segoe UI,sans-serif; }
  main { max-width: 42rem; margin: 12vh auto; padding: 0 1.5rem; }
  .mark { font-family:"IBM Plex Mono",monospace; color:var(--copper); letter-spacing:.12em; font-size:.8rem; }
  h1 { font-weight: 500; font-size: 2rem; margin: .4rem 0 1rem; }
  p { line-height: 1.5; color:#c5d0c2; }
  code { color:#f0d9a8; }
</style></head>
<body><main>
  <div class="mark">SOVA-WAF · 403</div>
  <h1>This request was blocked.</h1>
  <p>The inspection engine classified the request as malicious. Reference <code>{rid}</code>.</p>
</main></body></html>
"""


def block_html(request_id: str) -> str:
    return BLOCK_HTML.replace("{rid}", request_id)


def block_json(request_id: str, action: str = "block") -> dict:
    return {"error": "blocked", "action": action, "request_id": request_id}
