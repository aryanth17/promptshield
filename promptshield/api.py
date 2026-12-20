"""Minimal REST API so any app (in any language) can call PromptShield."""
from flask import Flask, jsonify, request
from .shield import PromptShield

app = Flask(__name__)
shield = PromptShield()


@app.post("/scan")
def scan():
    body = request.get_json(silent=True) or {}
    text = body.get("prompt")
    if not isinstance(text, str) or not text:
        return jsonify(error="JSON body must include a non-empty 'prompt' string"), 400
    if len(text) > 20_000:
        return jsonify(error="prompt too long"), 413
    return jsonify(shield.scan(text).to_dict())


@app.post("/scan-output")
def scan_output():
    body = request.get_json(silent=True) or {}
    text = body.get("response", "")
    safe, issues = shield.check_response(text)
    return jsonify(response=safe, issues=issues)


@app.get("/health")
def health():
    return jsonify(status="ok")


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8080)
