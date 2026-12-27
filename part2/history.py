import json
import os

import boto3
import psycopg
from psycopg.rows import dict_row


def get_password():
    if "DB_SECRET" not in os.environ:
        return os.environ["DB_PASSWORD"]

    client = boto3.client("secretsmanager", region_name="eu-north-1")
    secret = client.get_secret_value(SecretId=os.environ["DB_SECRET"])
    return json.loads(secret["SecretString"])["password"]


def connect():
    return psycopg.connect(
        host=os.environ.get("DB_HOST", "localhost"),
        dbname="phishing",
        user="postgres",
        password=get_password(),
        connect_timeout=5,
        row_factory=dict_row,
    )


def save_history(scan):
    with connect() as db:
        db.execute(
            """
            INSERT INTO scans
                (request_id, session_hash, ip_hash, file_hash, score, result, reasons, server)
            VALUES
                (%(request_id)s, %(session_hash)s, %(ip_hash)s, %(file_hash)s,
                 %(score)s, %(result)s, %(reasons)s, %(server)s)
            """,
            scan,
        )
        db.execute("DELETE FROM scans WHERE scanned_at < NOW() - INTERVAL '30 days'")


def load_history(session_hash):
    with connect() as db:
        return db.execute(
            """
            SELECT to_char(scanned_at AT TIME ZONE 'Asia/Jerusalem', 'YYYY-MM-DD HH24:MI') AS time,
                   left(file_hash, 8) AS file, score, result
            FROM scans
            WHERE session_hash = %s
            ORDER BY id DESC
            LIMIT 10
            """,
            (session_hash,),
        ).fetchall()
