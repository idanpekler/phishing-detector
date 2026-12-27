import json
import os
from datetime import datetime

HISTORY_FILE = "history.jsonl"


def save_history(name, analysis):
    record = {
        "time": datetime.now().strftime("%Y-%m-%d %H:%M"),
        "file": name,
        "score": analysis["score"],
        "result": analysis["result"],
    }
    with open(HISTORY_FILE, "a", encoding="utf-8") as file:
        file.write(json.dumps(record) + "\n")


def load_history():
    if not os.path.exists(HISTORY_FILE):
        return []

    records = []
    with open(HISTORY_FILE, encoding="utf-8") as file:
        for line in file:
            try:
                records.append(json.loads(line))
            except ValueError:
                continue

    records.reverse()
    return records[:10]