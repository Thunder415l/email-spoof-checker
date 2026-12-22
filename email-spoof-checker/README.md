# Email Spoof Checker

A small web app for SOC analyst learners. Paste raw email headers and it shows a clear verdict:

- **Likely spoofed**
- **Suspicious**
- **Looks genuine**

It checks SPF, DKIM and DMARC results from the `Authentication-Results` header. It also checks `From`, `Reply-To`, `Return-Path`, the display name, domain alignment, links in the body, and the `Received` chain for mismatches. Each check shows pass, warning or fail, with a plain-English note on what it means.

The app uses sample data only. It has no mail connection and sends nothing to the internet. It runs fully in the browser.

## How to run

You need Node.js 18 or newer. There are no packages to install.

```bash
npm start
```

Then open <http://localhost:3000> in a browser.

You can also open `index.html` directly in a browser. It works the same way.

## How to use

1. Copy raw headers from an email (in most mail apps: "Show original" or "View source").
2. Paste them into the text box. A full raw email also works. The tool reads the headers and skips the body.
3. Press **Check email**, or press **Ctrl+Enter** (Command+Enter on Mac).
4. Read the verdict, then read each check to learn why.

## Other features

- **Open email file (.eml)** - choose a saved email file (`.eml` or `.txt`). The tool fills the box and checks it.
- **Download report** - saves the verdict, summary, and all checks as `email-spoof-report.txt`.
- **Links in body** - the tool reads web links from the body text. It warns when a link goes to a different domain than the `From` address, or when a link shortener hides the real site.
- **Domain alignment** - the tool compares the SPF sending domain and the DKIM signing domain with the `From` domain. This is what DMARC looks at.

The 3 built-in sample buttons still give the same verdicts: **Likely spoofed**, **Suspicious**, and **Looks genuine**.

## Built-in samples

Press one of the sample buttons to load a test email:

- **Sample: spoofed** - The From address says `paypal.com`, but the mail was sent from another domain. SPF, DKIM and DMARC fail, and Reply-To points to a different domain. Verdict: **Likely spoofed**.
- **Sample: suspicious** - A newsletter with a softfail SPF result, no DKIM, no DMARC, and a different Reply-To domain. Verdict: **Suspicious**.
- **Sample: genuine** - SPF, DKIM and DMARC all pass. From, Reply-To and Return-Path agree. Verdict: **Looks genuine**.

## Files

- `index.html` - page layout
- `style.css` - styles, made for small phone screens
- `app.js` - header parser, checks, verdict logic, samples
- `server.mjs` - tiny static file server for local use (no dependencies)
- `render.yaml` - Render settings for free static site hosting

## Put it on GitHub first

GitHub comes first. Render deploys from a GitHub repository, so the code must be on GitHub before Render can connect to it.

1. Make a new empty repository on GitHub. Do not add a README or other files there.
2. Open a terminal in this folder. Run these commands one by one:

```bash
git init -b main
git add .
git commit -m "Email spoof checker"
git remote add origin https://github.com/YOUR-NAME/YOUR-REPO.git
git push -u origin main
```

Replace `YOUR-NAME/YOUR-REPO` with your GitHub user name and repository name.
If `git init -b main` does not work (old Git), run `git init`, then `git branch -M main` before the push.
If GitHub asks for a password, use a personal access token, not your GitHub password.
`node_modules` folder, log files, and the zip file are ignored by `.gitignore`.

You can also skip the terminal: on the empty GitHub repo page, click **uploading an existing file**, then drag all files in this folder onto the page and click **Commit changes**.

## Put it online with Render (after GitHub)

This app is fully static, so use a Render **Static Site**. Static sites are free and do not sleep when idle.

This folder has a `render.yaml` file. Render reads it and sets the build options for you.

1. Sign up at <https://render.com> with your GitHub account.
2. In the Render dashboard, click **New +**, then **Blueprint**.
3. Pick your GitHub repository and click **Connect** (or **Apply**).
4. Wait for the deploy to finish. Render gives you a public link like `https://email-spoof-checker.onrender.com`.

If Render says the name is taken, change `name:` inside `render.yaml` (for example to `email-spoof-checker-yourname`), push the change, and try again.

Without the Blueprint step, you can also click **New +**, then **Static Site**, pick the repo, set **Build Command** to `true` (or leave it empty), set **Publish Directory** to `.`, and click **Create Static Site**.

After this, every `git push` to `main` updates the live site on its own.

Optional: the `npm start` server is only for local use. Render Static Sites do not need it.

## Note

This is a learning aid. The verdict is based on the headers you paste. A real analyst also looks at the body, links, attachments and the mail server logs.
