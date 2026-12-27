from flask import Flask, render_template, request

from detector import analyze, read_email
from history import load_history, save_history

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 1024 * 1024


@app.errorhandler(413)
def file_too_large(e):
    error = "File is too large (max 1 MB)"
    return render_template("index.html", error=error, history=load_history()), 413


@app.route("/", methods=["GET", "POST"])
def home():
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
                save_history(uploaded.filename, analysis)
            else:
                error = "The file is empty"
        else:
            error = "Please choose a file first"

    history = load_history()
    return render_template("index.html", analysis=analysis, error=error, history=history)


if __name__ == "__main__":
    app.run(port=5000)
