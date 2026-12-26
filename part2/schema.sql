CREATE TABLE IF NOT EXISTS scans (
    id SERIAL PRIMARY KEY,
    scanned_at TIMESTAMPTZ DEFAULT NOW(),
    request_id TEXT,
    session_hash TEXT,
    ip_hash TEXT,
    file_hash TEXT,
    score INTEGER,
    result TEXT,
    reasons TEXT,
    server TEXT
);
