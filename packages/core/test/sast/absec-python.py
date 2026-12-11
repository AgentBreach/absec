import os
import pickle
import random
import subprocess
import hashlib
import tempfile
import jwt
import requests
import yaml


def commands(name):
    # ruleid: absec-py-subprocess-shell
    subprocess.run(f"ls {name}", shell=True)
    # ok: absec-py-subprocess-shell
    subprocess.run(["ls", name])
    # ruleid: absec-py-os-system
    os.system("rm " + name)
    # ok: absec-py-os-system
    os.system("ls")


def evals(code):
    # ruleid: absec-py-eval-exec
    eval(code)
    # ok: absec-py-eval-exec
    eval("1 + 1")


def deser(blob, text):
    # ruleid: absec-py-unsafe-deserialization
    pickle.loads(blob)
    # ruleid: absec-py-yaml-unsafe-load
    yaml.load(text)
    # ok: absec-py-yaml-unsafe-load
    yaml.load(text, Loader=yaml.SafeLoader)
    # ok: absec-py-yaml-unsafe-load
    yaml.safe_load(text)


def sql(cur, user_id):
    # ruleid: absec-py-sql-string-building
    cur.execute(f"SELECT * FROM users WHERE id = {user_id}")
    # ruleid: absec-py-sql-string-building
    cur.execute("SELECT * FROM users WHERE id = %s" % user_id)
    # ok: absec-py-sql-string-building
    cur.execute("SELECT * FROM users WHERE id = %s", (user_id,))


def http(url):
    # ruleid: absec-py-tls-verification-disabled
    requests.get(url, verify=False)
    # ok: absec-py-tls-verification-disabled
    requests.get(url, timeout=5)


def tokens(token, password):
    # ruleid: absec-py-jwt-signature-not-verified
    jwt.decode(token, options={"verify_signature": False})
    # ok: absec-py-jwt-signature-not-verified
    jwt.decode(token, key, algorithms=["HS256"])
    # ruleid: absec-py-weak-password-hash
    digest = hashlib.md5(password.encode()).hexdigest()
    # ok: absec-py-weak-password-hash
    etag = hashlib.md5(body).hexdigest()
    # ruleid: absec-py-insecure-random-secret
    reset_token = random.randint(100000, 999999)
    # ok: absec-py-insecure-random-secret
    delay = random.random()
    # ruleid: absec-py-tempfile-mktemp
    path = tempfile.mktemp()


# ruleid: absec-py-hardcoded-secret-key
SECRET_KEY = "django-insecure-abc123"
# ruleid: absec-py-hardcoded-secret-key
app.config["SECRET_KEY"] = "dev"
# ok: absec-py-hardcoded-secret-key
SECRET_KEY = os.environ["SECRET_KEY"]


def html(x):
    # ruleid: absec-py-unsafe-markup
    return mark_safe(x)


def html_ok():
    # ok: absec-py-unsafe-markup
    return mark_safe("<b>static</b>")


# ruleid: absec-py-cors-any-origin-with-credentials
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)
# ok: absec-py-cors-any-origin-with-credentials
app.add_middleware(CORSMiddleware, allow_origins=["https://app.example.com"], allow_credentials=True)

if __name__ == "__main__":
    # ruleid: absec-py-flask-debug
    app.run(debug=True)
