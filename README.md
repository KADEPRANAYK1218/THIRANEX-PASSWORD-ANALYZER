<div align="center">

# 🔐 Password Strength Analyzer

**A command-line tool that evaluates password strength, suggests stronger alternatives, and prevents password reuse.**

![Python](https://img.shields.io/badge/Python-3.8%2B-blue?logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/Dependencies-None-brightgreen)
![Category](https://img.shields.io/badge/Category-Cybersecurity-red)

</div>

---

## 📖 Overview

Weak passwords are one of the most common causes of account compromise. This tool analyzes a password, gives it a score out of 100, explains what is wrong with it, and recommends stronger replacements. It uses only the Python standard library, so there is nothing to install.

## ✨ Features

| 🎯 Requirement | ⚙️ Implementation |
|---|---|
| 📏 **Length check** | Tiers at 8, 12 and 16+ characters |
| 🔡 **Complexity check** | Lowercase, uppercase, digits and symbols |
| 🧮 **Entropy** | `length × log2(character pool size)` |
| 🦄 **Uniqueness** | Common-password list (with leetspeak detection), sequences (`1234`, `qwer`) and repeats (`aaa`) |
| 💡 **Stronger suggestions** | Hardened version of your password plus random ones from `secrets` |
| 🗄️ **Reuse prevention (optional)** | SQLite database of salted PBKDF2-SHA256 hashes, never plaintext |

## 🚀 Getting Started

**Requirements:** Python 3.8 or newer. No external packages.

```bash
python password_analyzer.py            # interactive mode with reuse database
python password_analyzer.py --no-db    # run without the database
python password_analyzer.py --history  # show how many hashes are stored
```

> 💻 **Tip:** If your online compiler says a module is unavailable, use `--no-db`. The program also falls back automatically when `sqlite3` is missing.

## 📊 Scoring System

| Rule | Points |
|---|---|
| Length ≥ 8 | ➕ 20 |
| Length ≥ 12 | ➕ 10 |
| Length ≥ 16 | ➕ 10 |
| Lowercase / Uppercase / Digit / Symbol | ➕ 10 each |
| Entropy > 50 bits | ➕ 20 |
| Predictable sequence | ➖ 10 |
| Repeated characters | ➖ 10 |
| Low character variety | ➖ 5 |
| Common password | 🚫 capped at 10 |

The final score is limited to the range 0 to 100.

| Score | Verdict |
|---|---|
| 0 – 29 | 🔴 Very Weak |
| 30 – 49 | 🟠 Weak |
| 50 – 69 | 🟡 Moderate |
| 70 – 89 | 🟢 Strong |
| 90 – 100 | 💪 Very Strong |

## 🖥️ Sample Output

```text
🔐 PASSWORD STRENGTH ANALYZER 🔐
==================================================
🔑 Enter a password to check: pass1234

╔════════════════════════════════════════════════╗
║            PASSWORD ANALYSIS REPORT            ║
╚════════════════════════════════════════════════╝
  Password : pass1234
  Length   : 8 characters
  Entropy  : 41.36 bits
──────────────────────────────────────────────────
  Score    : 0/100
  ░░░░░░░░░░░░░░░░░░░░░░░░░
  Verdict  : 🔴 VERY WEAK
──────────────────────────────────────────────────
❌ Issues found:
   • No uppercase letters
   • No symbols
   • Matches a commonly used password
   • Contains a predictable sequence (abcd, 1234, qwer)

💡 How to improve:
   → Longer is stronger: aim for 12+ characters.
   → Add uppercase letters.
   → Add symbols such as ! @ # $ %.

🛡️  Suggested stronger passwords:
   1. Pas$1234%9#41%   (80/100)
   2. 4Vqrm4m@NmCrqLvZ   (100/100)
   3. mb-0iSwYa#TQvhz%q=   (100/100)
```

## 🛡️ Security Notes

- 🔒 Only **salted, slow hashes** (PBKDF2-HMAC-SHA256, 200,000 iterations) are stored. Passwords are never saved or logged.
- 🎲 Suggestions use `secrets`, a cryptographically secure random source.
- ⚠️ Entropy is an estimate. That is why pattern and dictionary checks are included as well.
- 🌐 This is a learning project. It does not check breach databases such as Have I Been Pwned.

## 🧠 Concepts Learned

- Password entropy and why length beats complexity
- Salting and key stretching (PBKDF2)
- Secure randomness vs. ordinary random numbers
- Common attack patterns: dictionaries, leetspeak, keyboard walks

## 📁 Project Structure

```text
📦 password-strength-analyzer
 ┣ 📜 password_analyzer.py
 ┣ 📜 README.md
 ┗ 🗄️ password_history.db   (created automatically on first run)
```

---

<div align="center">

Made with ❤️ by **Pranay Kumar** · Cybersecurity Internship · Task 1

</div>
