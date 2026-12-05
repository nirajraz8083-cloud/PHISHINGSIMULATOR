# Phishing Awareness Simulator

A simple web app that **checks a suspicious link or e-mail** and **teaches you why it is dangerous**.
Based on the A6 project synopsis (BCA, Cloud Computing & Cyber Security, Vivekananda Global University).

**Live demo:** `https://<your-username>.github.io/<repo-name>/` (after you enable GitHub Pages, see below)

## What it does

| Feature | Where |
|---|---|
| Phishing checker for links and e-mails with a risk score (Safe / Suspicious / Phishing) | **Checker** tab |
| "Why was this flagged?" explanation and advice for every red flag | under each result |
| SPF / DKIM / DMARC check (read from the pasted `Authentication-Results` header) | e-mail mode |
| Look-alike domains (`paypa1.com`), brand misuse, IP links, `@` tricks, shorteners, odd endings | link and e-mail mode |
| From vs Reply-To mismatch, fake display name, urgency, threats, OTP/password requests, prizes, fees, risky attachments, link text mismatch | e-mail mode |
| Tips on spotting phishing in e-mails, SMS and websites | **Tips** tab |
| 8-question quiz on invented messages, with score and an explanation for every answer | **Quiz** tab |
| Scan history and quiz scores per user | **My history** tab |
| Admin panel: statistics, most common red flags, add/delete tips and quiz questions | **Admin** tab |

No real e-mail is ever sent. All brands and quiz messages are invented.

## Run it

Just open `index.html` in a browser. There is nothing to install.

## Deploy on GitHub Pages

1. Create a new repository and upload all files in this folder (keep `index.html` in the root).
2. Go to **Settings > Pages**.
3. Under **Build and deployment**, choose **Deploy from a branch**, select `main` and `/ (root)`, then **Save**.
4. After a minute the site is live at `https://<your-username>.github.io/<repo-name>/`.

## Files

```
index.html   page structure
style.css    styles (light and dark mode)
data.js      default tips, quiz questions and sample messages
checker.js   detection engine: red-flag rules, scoring, explanations
app.js       screens: checker, tips, quiz, history, admin
```

To add a new red flag, add an entry to `RULES` in `checker.js` (title, weight, why, action) and call `addFlag(ctx, 'yourId', detail)` where it is detected.

## Scoring

Each red flag adds its weight once (capped at 100): **0-19 Safe**, **20-49 Suspicious**, **50+ Phishing**.

## Static demo vs. the full Flask version

GitHub Pages can only host static files, so this version runs entirely in the browser:

| Synopsis item | In this demo |
|---|---|
| Flask back end, SQLite/MySQL | Replaced by `localStorage` (data stays in the user's own browser) |
| User registration and login | Simple name-based profile; admin uses a **demo password** (`admin123`) |
| VirusTotal and Google Safe Browsing | **Not included.** An API key placed in browser code would be public. These must be called from the Flask server |
| SPF/DKIM/DMARC DNS lookups | Reads the results already written in the e-mail headers instead of querying DNS |

The rule-based checks and the awareness layer are the same ideas as in the synopsis. The server-side parts belong in the Flask version.

## Privacy

Everything you paste is analysed in your browser and is never uploaded. A short snippet of each scan is saved in your own browser for the history page; use **Clear my history** to remove it. Do not paste real passwords or card numbers.

## Credits

Radhika Gupta, Pushp Raj, Neeraj Kumar, Rani Raj. Guided by Mr. Shubham Sir.

## References

Kumaraguru et al. (2007), Sheng et al. (2007), RFC 7208 (SPF), RFC 6376 (DKIM), RFC 7489 (DMARC), CERT-In phishing advisories, APWG trend reports.
