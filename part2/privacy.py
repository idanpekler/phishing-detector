import hashlib
import hmac
import os


def protect(value):
    key = os.environ["HASH_KEY"].encode()
    return hmac.new(key, value, hashlib.sha256).hexdigest()


def remove_file_names(reasons):
    clean = []
    for reason in reasons:
        if reason.startswith(("Dangerous attachment type", "Double file extension")):
            reason = reason.split(":")[0]
        clean.append(reason)
    return clean
