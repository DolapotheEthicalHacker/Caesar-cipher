# DolapoTester — Password Strength Checker 

A Python command-line tool that analyzes a password and rates it as **Weak**, **Medium**, or **Strong** based on length and character variety.

Built as **Project 1** of the DecodeLabs Cybersecurity Internship (2026 Batch) — Industrial Training Kit.

##  Overview

Weak passwords remain one of the leading causes of data breaches. This tool helps users evaluate their password's strength in real time, encouraging better password hygiene before they ever hit "submit" on a signup form.

##  Features

-  Checks password length (8+ characters minimum, bonus points for 12+)
-  Checks for uppercase letters
-  Checks for lowercase letters
-  Checks for numbers
-  Checks for special symbols
-  Flags common/leaked passwords (e.g. `password`, `123456`, `qwerty`)
-  Hides password input while typing, using `getpass` (just like a real login screen)
-  Gives a clear breakdown checklist + score + final verdict

## Built With

- Python 3
- `getpass` — secure, hidden password input
- `re` — regex-based symbol detection
- Pythonic idioms (`any()` with generator expressions) instead of manual loops, for cleaner and faster string checks

##  How to Run

1. Clone this repository:
   ```bash
   git clone https://github.com/yourusername/PasswordStrengthChecker.git
   cd PasswordStrengthChecker
   ```
2. Make sure Python 3 is installed:
   ```bash
   python3 --version
   ```
3. Run the script:
   ```bash
   python3 dolapotester.py
   ```
4. When prompted, type a password to test (input will be hidden) and press Enter.

##  Example Output

```
=== DecodeLabs Password Strength Checker ===
Enter a password to test:

--- Password Analysis ---
Length:              22 characters
[x] At least 8 characters
[x] 12+ characters (bonus)
[ ] Contains uppercase letter
[x] Contains lowercase letter
[x] Contains a number
[x] Contains a symbol
[x] Not a common leaked password

Score: 5/6
Verdict: Medium
--------------------------
```

##  Sample Test Results

| Password                  | Score | Verdict |
|----------------------------|-------|---------|
| `dolapo`                   | 1/6   | Weak    |
| `dolapoofdecodelabs@001`   | 5/6   | Medium  |

##  Planned Improvements

- Cross-check against a much larger leaked-password database
- Detect predictable patterns (sequences, keyboard walks like `qwerty123`)
- Suggest specific fixes to strengthen a weak password
- Add a strength meter (visual bar) for quick feedback

##  Author

**Adewumi Dolapo Sunday-DolapotheEthicalHacker** — Cybersecurity Intern, DecodeLabs (2026 Batch)

## 📄 License

This project was built for educational purposes as part of the DecodeLabs Industrial Training Kit.
