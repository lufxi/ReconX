"""ReconX database helper.

Creates the database and the MySQL user from your .env file using XAMPP's root account,
repairs XAMPP's damaged permission table if needed, and tests the login.

Run it from the ReconX folder with the venv active:   python fix_db.py
(If your XAMPP root user has a password, add MYSQL_ROOT_PASSWORD=... to .env first.)
"""
import os
import re
import sys

import pymysql
from dotenv import load_dotenv

load_dotenv()

HOST = os.getenv("MYSQL_HOST", "127.0.0.1")
PORT = int(os.getenv("MYSQL_PORT", "3306"))
APP_USER = os.getenv("MYSQL_USER", "reconx")
APP_PASS = os.getenv("MYSQL_PASSWORD", "")
DB_NAME = os.getenv("MYSQL_DATABASE", "reconx")
ROOT_PASS = os.getenv("MYSQL_ROOT_PASSWORD", "")

if not re.fullmatch(r"[A-Za-z0-9_]+", DB_NAME):
    sys.exit(f"Database name '{DB_NAME}' may only contain letters, numbers and underscores.")
if APP_USER == "root":
    sys.exit("MYSQL_USER is 'root' in your .env, so there is no separate user to create.\n"
             "Run only:  CREATE DATABASE IF NOT EXISTS " + DB_NAME + ";  and you are done.")

print(f"MySQL server: {HOST}:{PORT}")
print(f"Will set up: database '{DB_NAME}' and user '{APP_USER}' (password from .env)\n")

# ---- 1. log in as root -------------------------------------------------------------
try:
    conn = pymysql.connect(host=HOST, port=PORT, user="root", password=ROOT_PASS, autocommit=True)
except pymysql.err.OperationalError as exc:
    code = exc.args[0]
    if code == 1045:
        sys.exit("Could not log in as root: access denied.\n"
                 "-> If you set a root password in XAMPP, add this line to .env and run again:\n"
                 "   MYSQL_ROOT_PASSWORD=your-root-password")
    if code == 2003:
        sys.exit(f"Could not connect to MySQL on {HOST}:{PORT}.\n"
                 "-> Open the XAMPP Control Panel and click Start next to MySQL.")
    sys.exit(f"Could not log in as root: {exc}")
print("OK  logged in as root")
cur = conn.cursor()


def run(sql, args=None):
    """Run a statement; if XAMPP's permission table is damaged (error 1034), repair it and retry."""
    for attempt in (1, 2):
        try:
            cur.execute(sql, args)
            return
        except pymysql.err.OperationalError as exc:
            if exc.args[0] == 1034 and attempt == 1:
                print("..  permission table is damaged (error 1034), repairing it")
                cur.execute("REPAIR TABLE mysql.db")
                print("   ", cur.fetchall()[-1])
                continue
            raise


# ---- 2. database + user ------------------------------------------------------------
run(f"CREATE DATABASE IF NOT EXISTS `{DB_NAME}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci")
print(f"OK  database '{DB_NAME}' exists")

cur.execute("SELECT user, host FROM mysql.user WHERE user = %s", (APP_USER,))
print(f"    users named '{APP_USER}' before:", cur.fetchall() or "none")

for host in ("localhost", "127.0.0.1"):
    run("CREATE USER IF NOT EXISTS %s@%s IDENTIFIED BY %s", (APP_USER, host, APP_PASS))
    run("ALTER USER %s@%s IDENTIFIED BY %s", (APP_USER, host, APP_PASS))
    run(f"GRANT ALL PRIVILEGES ON `{DB_NAME}`.* TO %s@%s", (APP_USER, host))
run("FLUSH PRIVILEGES")
print(f"OK  user '{APP_USER}' created with the password from .env")
conn.close()

# ---- 3. test the real login the app will use ------------------------------------------
try:
    test = pymysql.connect(host=HOST, port=PORT, user=APP_USER, password=APP_PASS, database=DB_NAME)
    test.cursor().execute("SELECT 1")
    test.close()
except Exception as exc:  # noqa: BLE001
    sys.exit(f"\nFAILED  the app login still does not work: {exc}\n"
             "-> Send me this message and I will help.")

print(f"\nSUCCESS  '{APP_USER}' can log in and use '{DB_NAME}'.")
print("Now run:  python run.py")