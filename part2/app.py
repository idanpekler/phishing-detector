import logging
import secrets
import socket
import uuid

import psycopg
from botocore.exceptions import BotoCoreError, ClientError
from flask import Flask, g, render_template, request
from werkzeug.middleware.proxy_fix import ProxyFix

from detector import analyze, read_email
from history import load_history, save_history
from privacy import protect, remove_file_names

DATABASE_ERRORS = (psycopg.Error, BotoCoreError, ClientError)

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1)
app.config["MAX_CONTENT_LENGTH"] = 1024 * 1024


@app.before_request
def start_request():
    g.request_id = uuid.uuid4().hex
    g.session_id = request.cookies.get("session_id") or secrets.token_hex(16)
    g.session_hash = protect(g.session_id.encode())


@app.after_request
def finish_request(response):
    if request.path != "/health":
        response.set_cookie("session_id", g.session_id, httponly=True, samesite="Lax")
        app.logger.info(
            "request=%s session=%s method=%s status=%s",
            g.request_id, g.session_hash[:12], request.method, response.status_code,
        )
    return response


@app.route("/health")
def health():
    return "ok"


@app.errorhandler(413)
def file_too_large(e):
    error = "File is too large (max 1 MB)"
    return render_template("index.html", error=error, history=update_history()), 413


def save_scan(data, analysis):
    save_history({
        "request_id": g.request_id,
        "session_hash": g.session_hash,
        "ip_hash": protect(request.remote_addr.encode()),
        "file_hash": protect(data),
        "score": analysis["score"],
        "result": analysis["result"],
        "reasons": "; ".join(remove_file_names(analysis["reasons"])),
        "server": socket.gethostname(),
    })


def update_history(data=None, analysis=None):
    try:
        if analysis:
            save_scan(data, analysis)
        return load_history(g.session_hash)
    except DATABASE_ERRORS as error:
        app.logger.error("Database problem: %s", type(error).__name__)
        return None


@app.route("/", methods=["GET", "POST"])
def home():
    data = None
    analysis = None
    error = None

    if request.method == "POST":
        uploaded = request.files.get("email_file")

        if uploaded and uploaded.filename:
            data = uploaded.read()
            text = read_email(data)

            if b"\x00" in data:
                error = "This is not an email file"
            elif text.strip():
                analysis = analyze(text)
            else:
                error = "The file is empty"
        else:
            error = "Please choose a file first"

    history = update_history(data, analysis)
    return render_template("index.html", analysis=analysis, error=error, history=history)


if __name__ == "__main__":
    app.run(port=5000)
