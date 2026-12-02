# Learning LeakSweep

This guide teaches only the ideas this project uses, but each one properly: what happens behind the scenes, a small worked example, a quick self check, and a challenge to do in the code. Read it with the code open.

**Suggested order:** chapters 1 and 2 first (no code), then each chapter alongside its file.

| Chapter | Idea | File |
|---|---|---|
| 1 | What a secret is and how it leaks | none |
| 2 | Why deleting a file does not delete the secret | `sources.py` |
| 3 | Finding secrets with regular expressions | `rules.py`, `scanner.py` |
| 4 | Entropy: measuring randomness | `entropy.py` |
| 5 | Triage: real key or placeholder? | `triage.py` |
| 6 | From hits to findings | `scanner.py` |
| 7 | Reports people can act on | `report.py`, `cli.py` |
| 8 | Talking about it in an interview | none |
| 9 | What to build next | none |

---

## 1. What a secret is and how it leaks

**The problem.** Apps talk to other services (Stripe, OpenAI, a database) and prove who they are with a **secret**: an API key, a token, a password or a private key. Whoever holds the secret *is* your app as far as that service knows. If it leaks, a stranger can spend your money, read your users' data or run up your AI bill.

**How it leaks.** Almost always by accident:

1. A developer writes `STRIPE_KEY = "sk_live_..."` straight into the code to test something. That is called **hardcoding**.
2. They commit a `.env` file before adding it to `.gitignore`.
3. They push to a public GitHub repo, or ship it inside a mobile app.

Automated bots scan public commits for these patterns all the time, which is why the fix is urgent. CloudSEK's BeVigil does the defensive version of this for mobile apps: it searches app packages for hardcoded keys and warns the companies.

**Key terms**

| Term | Meaning |
|---|---|
| Secret / credential | Anything that proves identity to a service: key, token, password, private key |
| Hardcoded | Written directly in source code instead of read from the environment |
| Revoke | Make a secret stop working |
| Rotate | Revoke the old secret and issue a new one |
| Blast radius | Everything an attacker can reach with this one secret |
| False positive | The tool says "secret", but it is not one |
| False negative | A real secret the tool missed |

**Self check:** your `.env` file holds a real key, `.gitignore` lists `.env`, and you never committed it. Is that a leak? *(No. It never left your machine. That is why LeakSweep scans only files git tracks.)*

---

## 2. Why deleting a file does not delete the secret

**Behind the scenes.** Git does not store "changes". Each commit stores a full **snapshot**, using three kinds of objects inside `.git/objects`:

- **blob**: the contents of one file, named by the hash of those contents
- **tree**: a folder listing, which says "file `.env` is blob `a1b2...`"
- **commit**: points to one tree (the snapshot), its parent commit, the author and the date

**Dry run.** Follow the demo repo:

```
commit 2 "Add env config"       tree -> .env -> blob 7f3c  (holds the MongoDB password)
commit 3 "Remove .env"          tree -> (no .env)
```

Commit 3's tree no longer lists `.env`, but blob `7f3c` is still in `.git`, and commit 2 still points to it. Anyone who clones gets every object, so:

```bash
git log -p              # shows the diff of commit 2, password included
git show <commit2>:.env # prints the old file in full
```

That is why `sources.history()` runs `git log --all -p -U0`: every line ever **added** on any branch, with zero lines of context (`-U0`), so we read only what changed.

**How the parser keeps track** (in `sources.py`):

- A header line we asked for with `--format=%x00%H%x00%ad` tells us the commit hash and date.
- `+++ b/.env` tells us which file the next lines belong to.
- `@@ -0,0 +1,3 @@` tells us the new lines start at line 1.
- Each line starting with `+` is an added line; we count up from that number.

**Self check:** you committed `.env` last week. Today you add `.env` to `.gitignore`. Does git stop tracking it? *(No. `.gitignore` only affects untracked files. You also need `git rm --cached .env`, and the old commits still hold it anyway.)*

**Challenge:** run the demo, then use `git log --oneline` and `git show <hash>:.env` inside `demo-leaky-repo` to read the "deleted" secrets yourself.

---

## 3. Finding secrets with regular expressions

**Why prefixes matter.** Many providers put a fixed prefix on their keys: AWS uses `AKIA`, GitHub uses `ghp_`, Stripe uses `sk_live_`. Random text almost never starts with those letters followed by exactly the right length, so a prefix rule is **precise**: it rarely fires on something harmless.

**Reading one rule** (from `rules.py`):

```
\b (?P<secret> (?:AKIA|ASIA) [0-9A-Z]{16} ) \b
```

| Piece | Meaning |
|---|---|
| `\b` | a word boundary: the key is not glued to other letters |
| `(?P<secret> ... )` | a named group; `m.group("secret")` gives us exactly the key |
| `(?:AKIA\|ASIA)` | either prefix (ASIA is used for temporary keys) |
| `[0-9A-Z]{16}` | exactly 16 capital letters or digits |

**The generic rule** catches any provider by the variable name instead: `NEXTAUTH_SECRET=...`, `"password": "..."`. It fires far more often, so it is the one that needs entropy (chapter 4) and triage (chapter 5).

**Two traps the scanner handles** (in `scanner.match_line`):

1. **Double counting.** `OPENAI_API_KEY=sk-proj-...` matches the OpenAI rule *and* the generic rule. Provider rules run first and record the span (start and end position) of the text they matched. The generic rule skips anything starting inside a span that is already taken.
2. **Code is not a value.** In `app.py`, `api_key = load_key()` is a function call. So in code files the generic rule only counts quoted values like `api_key = "..."`. In `.env` files, unquoted values are normal, so they count. <!-- leaksweep:ignore -->

**Dry run:** the line `stripe.api_key = "sk_live_Ab3..."` in `app/payments.py`:

1. The Stripe live rule matches `sk_live_Ab3...` and records its span.
2. The generic rule matches the name `api_key` with the value `sk_live_Ab3...`, but that value starts inside the Stripe span, so it is skipped.
3. Result: one finding, "Stripe live secret key".

**Self check:** why does the AWS pattern start and end with `\b`? *(Without it, `XAKIA...` inside a longer random string would match, giving false positives.)*

**Challenge:** add a rule for SendGrid keys, which look like `SG.` + 22 characters + `.` + 43 characters. Write a test that builds a fake one at runtime (see `tests/conftest.py`), then run `python -m pytest`.

---

## 4. Entropy: measuring randomness

**The idea.** A real key is made by a random generator, so every character is hard to predict. A placeholder is typed by a human, so it repeats letters and uses words. **Shannon entropy** puts a number on that: the average number of bits you need to describe each character.

```
H = - sum over each distinct character of  p × log2(p)
    where p = (how often that character appears) / (length of the string)
```

**Worked examples** (these are real outputs of `entropy.py`):

| String | Why | Entropy |
|---|---|---|
| `aaaa` | one character, fully predictable | 0.00 |
| `abab` | two characters, 50/50 | 1.00 |
| `aaab` | mostly `a` | 0.81 |
| `abcd` | four equally common characters | 2.00 |
| `password` | 7 distinct, `s` twice | 2.75 |
| `abcdefgh` | 8 distinct | 3.00 |
| random 32 character key | spread over 62 possible characters | about 4.6 |

**Step by step for `password`:** 8 characters. `s` appears twice, so p = 2/8 = 0.25 and it contributes 0.25 × 2 = 0.5 bits. The other 6 characters each appear once, so p = 1/8 and each contributes 0.125 × 3 = 0.375 bits, which is 6 × 0.375 = 2.25. Total: 0.5 + 2.25 = **2.75**.

**A subtle limit:** a string of length n can never score more than log2(n), because it has at most n distinct characters. An 8 character string tops out at exactly 3.0. That is why the generic rule asks for at least 8 characters *and* entropy of at least 3.0: a short value can only pass if every character is different.

**Why only the generic rule uses it:** a provider rule already proved the format. The generic rule only knows "a variable with KEY in its name", so randomness is the evidence that the value is real.

**Self check:** which scores higher, `aab` or `abc`? *(`abc`: three equally common characters give log2(3) ≈ 1.58, while `aab` gives about 0.92.)*

**Challenge:** in a Python shell, run `shannon_entropy` on five values from your own `.env.example` files and five real looking keys you generate with `secrets.token_urlsafe(24)`. Where would you put the threshold?

---

## 5. Triage: real key or placeholder?

This is the part of the job that CloudSEK's description names directly: "determine if a leaked token or exposed API is a real risk vs. a placeholder/example value". A scanner that cries wolf gets ignored, so every hit gets a **verdict** and **reasons**.

`triage.triage()` runs checks from most certain to least certain. Checks 1 to 7 end the decision on the spot; checks 8 to 10 can stack, each one lowering the severity further:

| # | Check | Example | Verdict |
|---|---|---|---|
| 1 | Published documentation example | `AKIAIOSFODNN7EXAMPLE` | likely placeholder |
| 2 | Template variable | `${DB_PASS}`, `{{ token }}` | likely placeholder |
| 3 | Placeholder text | `your-key-here`, `<password>`, `xxxx` | likely placeholder |
| 4 | 3 or fewer distinct characters | `aaaaaaaa` | likely placeholder |
| 5 | Environment reference (generic rule) | `process.env.API_KEY` | likely placeholder |
| 6 | Dotted code reference (generic rule) | `settings.secret_key` | likely placeholder |
| 7 | Entropy below the rule's minimum | `aaaaaaaabcde` (1.6) | likely placeholder |
| 8 | Human word inside | `password123` | needs review, severity down |
| 9 | Database host is local | `@localhost` | needs review, severity low |
| 10 | Test, docs or template file | `tests/`, `.env.example` | needs review, severity down |
| 11 | None of the above | random `ghp_...` | likely real |

**Precision vs recall.** Every check you add removes false positives (more **precision**) but risks hiding a real key (less **recall**). For example, check 3 treats anything containing `1234` as a placeholder. A real random key containing `1234` is rare but possible. Security tools usually lean towards recall for high severity formats and towards precision for the noisy generic rule. That trade-off is the conversation interviewers want to have.

**Why "needs review" exists.** `postgres://dev:password123@localhost` in a test file is probably a dev default. But if that same password is used in production, it is a real and weak credential. The tool cannot know, so it hands the decision to a person and says why. <!-- leaksweep:ignore -->

**Self check:** classify these before running the code: `sk_live_` + 24 random characters in `tests/test_pay.py`; `NEXTAUTH_SECRET=changeme`; `mongodb://admin:Xk29fLq0@cluster0.mongodb.net`. *(needs review; likely placeholder; likely real.)* <!-- leaksweep:ignore -->

**Challenge:** the demo's `.env.example` uses `sk-your-openai-key-here`. Write a test proving it is a placeholder, then find which check catches it and why the OpenAI rule itself did not fire. *(Hint: count the characters after `sk-`.)*

---

## 6. From hits to findings

The same secret is usually seen more than once: in the current file, and in the commit that added it. `scanner.scan()` merges hits by the key `(rule id, secret)` into one **Finding** and records:

- `in_current_files`: is it still there now?
- `commit` and `date`: the **oldest** commit that added it. `git log` lists newest first, so the scanner keeps overwriting and the last one it sees is the oldest.
- `only_in_history`: in history but not in current files. That is the classic "I deleted my .env" case.

**Dry run with the demo repo** (4 commits, newest first in `git log`):

| Commit | What happened | Effect on findings |
|---|---|---|
| 4 | deploy script with GitHub token | token found in history; it is also in current files |
| 3 | `.env` deleted | no added lines, nothing found |
| 2 | `.env` added | 3 secrets found, none in current files, so `only_in_history` |
| 1 | Stripe key and placeholders | Stripe key found; it is also in current files |

**Self check:** a key was added in commit 1, removed in commit 2, and added again in commit 5. How many findings does LeakSweep report, and which commit does it show? *(One finding, because the key is the same (rule, secret) pair, and it shows commit 1, the oldest.)*

---

## 7. Reports people can act on

**Masking.** `report.mask()` shows the first 4 and last 2 characters: `sk_l************jU`. That is enough to recognise which key it is, but useless to an attacker. Reports get pasted into tickets and chats, and a report with full keys becomes the next leak. The tests check that no report ever holds a raw secret.

**The order of the fix matters.** Each finding lists steps, and **rotate first** always comes first. By the time you notice, the key may already be copied by a bot, a fork or an old clone. Cleaning history protects the future; only rotation stops someone who already has the key.

**Exit codes make it a gate.** `cli.should_fail()` returns code 1 if any non-placeholder finding is at or above `--fail-on`. A CI job that runs LeakSweep fails the build when someone pushes a key. This repo's own CI does exactly that to itself, which is also how this project caught its own false positives during development (an f-string `{rand(16)}` looked like a password; check 2 in chapter 5 now handles it).

**Challenge:** add a `--format sarif` option. SARIF is the JSON format GitHub code scanning reads, so findings would show up in the repo's Security tab.

---

## 8. Talking about it in an interview

**30 second pitch.** "LeakSweep scans a repository and its full git history for leaked credentials. The interesting part isn't the regex, it's triage: for every hit it decides whether it's a real key, something to review, or a placeholder like the AWS docs example key, and explains why using entropy, placeholder patterns, template variables and file context. It also flags secrets that were deleted but are still in history, which is the most common real world mistake. I ran it on my own GitHub repos and found [your real result]."

**Questions you should be ready for**

- *Why scan history and not just the files?* Git stores snapshots; deleted files stay readable in old commits (chapter 2).
- *How do you reduce false positives?* Provider prefixes for precision, entropy for the generic rule, then ordered triage checks (chapters 3 to 5).
- *What does entropy actually measure?* Average bits per character; worked example for `password` (chapter 4).
- *What would you do if you found a live key in a company's public repo?* Do not use it. Report it privately to the company (responsible disclosure) so they can rotate it.
- *What can't it catch?* Unknown formats, keys split across lines, secrets inside binaries or APKs.
- *Why not check whether the key works?* Using someone else's credential, even to test it, is unauthorised access. Validation belongs to the key's owner.

**Your first real result:** clone your own repos fresh and scan them (see the README quick start). Use the real counts in your pitch and on your resume, and rotate anything it finds.

---

## 9. What to build next (parked until the basics feel solid)

1. **Mobile apps (closest to BeVigil):** an APK is a zip file. Unzip it, scan `res/values/strings.xml` and the decompiled code for the same patterns.
2. **Scan a whole GitHub account:** list a user's public repos with the GitHub REST API, clone each one, scan, and produce one combined report.
3. **Pre-commit hook:** run LeakSweep on staged changes so a key never gets committed in the first place.
4. **Smarter triage:** keep a list of hashes of known false positives (a baseline file), so repeat scans only show new findings.
5. **Regex safety:** read about catastrophic backtracking (ReDoS) and check whether any rule could be slow on a very long line.

Only scan repositories you own or have permission to test.
