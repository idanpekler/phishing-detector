from flask import Flask, render_template, request

from detector import analyze
from history import load_history, save_history

app = Flask(__name__)


@app.route("/", methods=["GET", "POST"])
def home():
    analysis = None
    error = None

    if request.method == "POST":
        uploaded = request.files.get("email_file")

        if uploaded and uploaded.filename:
            text = uploaded.read().decode("utf-8", errors="replace")
            analysis = analyze(text)
            save_history(uploaded.filename, analysis)
        else:
            error = "Please choose a file first"

    history = load_history()
    return render_template("index.html", analysis=analysis, error=error, history=history)


if __name__ == "__main__":
    app.run(port=5000, debug=True)