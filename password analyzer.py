#!/usr/bin/env python3
"""
Password Strength Analyzer
--------------------------
Evaluates password length, complexity, entropy and uniqueness, suggests
stronger alternatives, and (optionally) stores salted hashes of previously
used passwords in SQLite so they cannot be reused.

Standard library only. Python 3.8+.

Usage:
    python password_analyzer.py                 # interactive mode
    python password_analyzer.py --no-db         # skip reuse database
    python password_analyzer.py --history       # show how many hashes stored
"""

import hashlib
import math
import os
import string
import sys

# Optional modules: some online compilers don't provide them, so the
# program falls back gracefully instead of crashing on import.
try:
    import sqlite3
except ImportError:
    sqlite3 = None
try:
    import secrets
except ImportError:
    import random
    secrets = random.SystemRandom()
    secrets.randbelow = lambda n: secrets.randrange(n)

DB_FILE = "password_history.db"
PBKDF2_ITERATIONS = 200_000

COMMON_PASSWORDS = {
    "password", "password1", "password123", "123456", "12345678", "123456789",
    "1234567890", "qwerty", "qwerty123", "abc123", "letmein", "welcome",
    "admin", "admin123", "iloveyou", "monkey", "dragon", "football",
    "baseball", "login", "master", "sunshine", "princess", "pass1234",
    "passw0rd", "p@ssw0rd", "111111", "000000", "changeme", "trustno1",
}

KEYBOARD_ROWS = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890"]
LEET = str.maketrans({"@": "a", "4": "a", "3": "e", "1": "i", "!": "i",
                      "0": "o", "$": "s", "5": "s", "7": "t"})


# ---------------------------------------------------------------- analysis
def calculate_entropy(password: str) -> float:
    """Shannon-style estimate: length * log2(size of character pool)."""
    pool = 0
    if any(c.islower() for c in password):
        pool += 26
    if any(c.isupper() for c in password):
        pool += 26
    if any(c.isdigit() for c in password):
        pool += 10
    if any(c in string.punctuation for c in password):
        pool += len(string.punctuation)
    if any(c not in string.printable for c in password):
        pool += 32  # non-ASCII characters
    return len(password) * math.log2(pool) if pool else 0.0


def has_sequence(password: str, n: int = 4) -> bool:
    """Detect runs like 1234, abcd, qwer (forward or backward)."""
    p = password.lower()
    sources = [string.ascii_lowercase, string.digits] + KEYBOARD_ROWS
    for src in sources:
        for s in (src, src[::-1]):
            for i in range(len(s) - n + 1):
                if s[i:i + n] in p:
                    return True
    return False


def has_repeats(password: str, n: int = 3) -> bool:
    """Detect the same character repeated n+ times (aaa, 111)."""
    return any(password[i] == password[i + 1] == password[i + 2]
               for i in range(len(password) - n + 1))


def is_common(password: str) -> bool:
    p = password.lower()
    return p in COMMON_PASSWORDS or p.translate(LEET) in COMMON_PASSWORDS


def analyze(password: str) -> dict:
    """Return score (0-100), verdict, entropy, issues and suggestions."""
    score = 0
    issues, tips = [], []
    length = len(password)
    entropy = calculate_entropy(password)

    # --- rule-based scoring (max 110, capped at 100) ---
    if length >= 8:
        score += 20
    else:
        issues.append("Shorter than 8 characters")
        tips.append("Use at least 12 characters.")
    if length >= 12:
        score += 10
    if length >= 16:
        score += 10
    if length < 12 and length >= 8:
        tips.append("Longer is stronger: aim for 12+ characters.")

    checks = [
        (any(c.islower() for c in password), "lowercase letters",
         "Add lowercase letters."),
        (any(c.isupper() for c in password), "uppercase letters",
         "Add uppercase letters."),
        (any(c.isdigit() for c in password), "digits",
         "Add digits."),
        (any(c in string.punctuation for c in password), "symbols",
         "Add symbols such as ! @ # $ %."),
    ]
    for ok, name, tip in checks:
        if ok:
            score += 10
        else:
            issues.append(f"No {name}")
            tips.append(tip)

    if entropy > 50:
        score += 20
    else:
        tips.append("Increase unpredictability (entropy is below 50 bits).")

    # --- uniqueness / pattern penalties ---
    if is_common(password):
        score = min(score, 10)
        issues.append("Matches a commonly used password")
        tips.append("Avoid common passwords and simple substitutions "
                    "(e.g. p@ssw0rd).")
    if has_sequence(password):
        score -= 10
        issues.append("Contains a predictable sequence (abcd, 1234, qwer)")
        tips.append("Avoid sequences and keyboard patterns.")
    if has_repeats(password):
        score -= 10
        issues.append("Contains repeated characters (aaa, 111)")
        tips.append("Avoid repeating the same character.")
    if length and len(set(password)) < length * 0.5:
        score -= 5
        issues.append("Low character variety")

    score = max(0, min(100, score))
    if score < 30:
        verdict = "Very Weak"
    elif score < 50:
        verdict = "Weak"
    elif score < 70:
        verdict = "Moderate"
    elif score < 90:
        verdict = "Strong"
    else:
        verdict = "Very Strong"

    return {"length": length, "entropy": round(entropy, 2), "score": score,
            "verdict": verdict, "issues": issues, "tips": tips}


# ------------------------------------------------------------ suggestions
def generate_strong_password(length: int = 16) -> str:
    """Cryptographically secure random password with all 4 classes."""
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*-_=+?"
    while True:
        pw = "".join(secrets.choice(alphabet) for _ in range(length))
        if (any(c.islower() for c in pw) and any(c.isupper() for c in pw)
                and any(c.isdigit() for c in pw)
                and any(c in "!@#$%^&*-_=+?" for c in pw)
                and not has_sequence(pw) and not has_repeats(pw)):
            return pw


def strengthen(password: str) -> str:
    """Make a stronger variant of the user's own password."""
    swaps = {"a": "@", "e": "3", "i": "!", "o": "0", "s": "$"}
    out = "".join(swaps.get(c, c) if secrets.randbelow(2) else c
                  for c in password.lower())
    out = out.capitalize()
    extra = "".join(secrets.choice(string.digits + "!@#$%^&*")
                    for _ in range(max(4, 14 - len(out))))
    return out + extra


def suggest_alternatives(password: str, count: int = 3) -> list:
    alts = [strengthen(password)]
    alts += [generate_strong_password(16 + 2 * i) for i in range(count - 1)]
    return alts


# ------------------------------------------------------- reuse database
class PasswordHistory:
    """Stores salted PBKDF2 hashes only. Plaintext is never saved."""

    def __init__(self, path: str = DB_FILE):
        if sqlite3 is None:
            raise RuntimeError("sqlite3 not available")
        self.conn = sqlite3.connect(path)
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS history ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, "
            "salt BLOB NOT NULL, hash BLOB NOT NULL, "
            "created TEXT DEFAULT CURRENT_TIMESTAMP)")
        self.conn.commit()

    @staticmethod
    def _hash(password: str, salt: bytes) -> bytes:
        return hashlib.pbkdf2_hmac("sha256", password.encode(), salt,
                                   PBKDF2_ITERATIONS)

    def was_used(self, password: str) -> bool:
        for salt, stored in self.conn.execute("SELECT salt, hash FROM history"):
            if self._hash(password, salt) == stored:
                return True
        return False

    def add(self, password: str) -> None:
        salt = os.urandom(16)
        self.conn.execute("INSERT INTO history (salt, hash) VALUES (?, ?)",
                          (salt, self._hash(password, salt)))
        self.conn.commit()

    def count(self) -> int:
        return self.conn.execute("SELECT COUNT(*) FROM history").fetchone()[0]


# --------------------------------------------------------------------- CLI
WIDTH = 50
ICONS = {"Very Weak": "🔴", "Weak": "🟠", "Moderate": "🟡",
         "Strong": "🟢", "Very Strong": "💪"}


def line(char: str = "─") -> str:
    return char * WIDTH


def bar(score: int, width: int = 25) -> str:
    filled = round(score / 100 * width)
    return "█" * filled + "░" * (width - filled)


def read_password() -> str:
    try:
        return input("🔑 Enter a password to check: ")
    except (EOFError, KeyboardInterrupt):
        print()
        sys.exit(0)


def show_report(pw: str, r: dict, reused: bool) -> None:
    icon = ICONS[r["verdict"]]
    print("\n" + "╔" + "═" * (WIDTH - 2) + "╗")
    print("║" + "PASSWORD ANALYSIS REPORT".center(WIDTH - 2) + "║")
    print("╚" + "═" * (WIDTH - 2) + "╝")
    print(f"  Password : {pw}")
    print(f"  Length   : {r['length']} characters")
    print(f"  Entropy  : {r['entropy']} bits")
    print(line())
    print(f"  Score    : {r['score']}/100")
    print(f"  {bar(r['score'])}")
    print(f"  Verdict  : {icon} {r['verdict'].upper()}")
    if reused:
        print("  Reuse    : ⛔ REJECTED - used before")
    print(line())

    if r["issues"]:
        print("❌ Issues found:")
        for i in r["issues"]:
            print(f"   • {i}")
    else:
        print("✅ No issues found")

    if r["tips"]:
        print("\n💡 How to improve:")
        for t in r["tips"]:
            print(f"   → {t}")


def main() -> None:
    args = sys.argv[1:]
    db = None
    if "--no-db" not in args:
        try:
            db = PasswordHistory()
        except Exception:
            print("(Database unavailable - running without reuse check)\n")
    if "--history" in args:
        print(f"Stored password hashes: {db.count() if db else 0}")
        return

    print("🔐 PASSWORD STRENGTH ANALYZER 🔐")
    print(line("="))
    while True:
        pw = read_password()
        if not pw:
            print("⚠️  Please enter a password.\n")
            continue

        r = analyze(pw)
        reused = bool(db and db.was_used(pw))
        show_report(pw, r, reused)

        if r["score"] < 70 or reused:
            print("\n🛡️  Suggested stronger passwords:")
            for n, a in enumerate(suggest_alternatives(pw), 1):
                print(f"   {n}. {a}   ({analyze(a)['score']}/100)")
        elif db:
            db.add(pw)
            print("\n💾 Password accepted - hash saved to prevent reuse.")

        print(line("="))
        if input("🔁 Check another? (y/n): ").strip().lower() != "y":
            print("👋 Stay secure!")
            break
        print()


if __name__ == "__main__":
    main()
