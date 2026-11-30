import hashlib

from app.enforcement.decision_engine import verify_challenge


def verify_proof(secret: str, client: str, cookie: str) -> bool:
    try:
        token, nonce = cookie.rsplit(".", 1)
        if len(nonce) > 12 or not nonce.isdigit() or not verify_challenge(secret, client, token):
            return False
        digest = hashlib.sha256(f"{token}:{nonce}".encode()).digest()
        return digest[0] == 0 and digest[1] < 16
    except ValueError:
        return False


CHALLENGE_HTML = """<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>SOVA challenge</title></head>
<body>
<p>Verifying your browser…</p>
<script>
async function pow(token) {
  const enc = new TextEncoder();
  let n = 0;
  while (true) {
    const buf = await crypto.subtle.digest("SHA-256", enc.encode(token + ":" + n));
    const v = new Uint8Array(buf);
    if (v[0] === 0 && v[1] < 16) return n;
    n++;
  }
}
(async () => {
  const token = "{token}";
  const n = await pow(token);
  document.cookie = "sova_challenge={token}." + n + "; path=/; SameSite=Lax";
  location.reload();
})();
</script>
</body></html>
"""
