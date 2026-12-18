# Secure Repo

A Chrome extension that checks a GitHub repository before you run it. Some
repositories look like ordinary code and quietly do something else: send your
credentials to a server, download a second file and run it, or open a
connection so someone can control your machine. Secure Repo scans the whole
repository and shows you what it found.

No AI, no API keys, no account, no backend. Everything runs in your browser.

## Using it

Click the Secure Repo icon in the toolbar. The popup has two ways to start:

- **Check this repo** — scans the GitHub repository open in the current tab.
- **Or check another repository** — paste a link such as
  `https://github.com/owner/repo` (or just `owner/repo`) and press **Check**.

The popup shows the verdict, counts by severity, the top findings and the
flagged servers. **Open full report** opens a page with everything: each
finding with its file, line and code, and every external server the repository
mentions.

## What it looks for

- **External servers** — every URL, host and raw IP, including ones hidden in
  base64, hex or reversed strings. Discord and Telegram webhooks, paste sites,
  anonymous file hosts, tunnels, dynamic DNS and raw IPs are flagged.
- **Data theft** — environment dumps, SSH and cloud keys, browser passwords and
  cookies, Discord tokens, crypto wallets, keyloggers, clipboard hijackers.
- **Download-and-run** — installers piped straight from the network into a
  shell, PowerShell download cradles, code that executes fetched or decoded
  content.
- **Backdoors** — reverse shells, sockets wired to a shell, keys added to
  `authorized_keys`.
- **Things that run on their own** — npm `postinstall`, `setup.py` hooks,
  VS Code `folderOpen` tasks, `.pth` files, AI-agent configs.
- **Concealment** — obfuscated code, code pushed off-screen with whitespace,
  invisible Unicode, executables disguised as images, password-protected zips.
- Persistence, tampering with security tools, miners, destructive commands,
  and READMEs that talk you into switching your protection off first.

## Install (unpacked)

1. Open `chrome://extensions`.
2. Turn on **Developer mode** (top right).
3. Click **Load unpacked** and choose this folder.
4. Pin Secure Repo from the extensions menu.

## How it works

1. The service worker downloads the repository's default branch as one
   `.tar.gz` from `codeload.github.com` and unpacks it as a stream, in memory.
   Nothing is written to disk and nothing from the repository is executed.
2. Every text file is matched against about 65 rules; binary files are
   identified by their first bytes.
3. A rule-based verdict is computed: *High risk*, *Suspicious*, *Low risk* or
   *No threats found*.

Results are kept in `chrome.storage.session` and disappear when the browser
closes.

| File | Purpose |
| --- | --- |
| `manifest.json` | Manifest V3 |
| `popup.html`, `src/popup.js` | The toolbar popup |
| `report.html`, `src/report.js` | The full report page |
| `src/background.js` | Service worker that runs scans |
| `src/scan.js` | Download, tar reader, report assembly |
| `src/engine.js` | Pattern-scan engine |
| `src/rules-data.js` | Rules, host lists, file-type tables |
| `src/ui.js` | Shared rendering |

### Permissions

- `activeTab` — read the URL of the tab you are on when you open the popup.
- `storage` — keep results for the browser session.
- `codeload.github.com` — download the repository.
- `api.github.com` — stars, creation date and release file names (optional; the
  scan works without it, and the unauthenticated limit is 60 requests an hour).

## Limits

- Public repositories only, latest commit of the default branch only.
- Release downloads, submodules and dependencies fetched at install time are
  not scanned. Binaries and archives are flagged, not unpacked.
- This is pattern matching. Matches in tests and examples are reported one
  severity lower because test suites contain hostile-looking strings on
  purpose. Expect some false positives, and remember that a careful author can
  avoid known patterns: *No threats found* means nothing was spotted, not that
  the code is safe.
- A file where many different rules match inside regular expressions is
  treated as a list of detection signatures (this extension's own
  `src/rules-data.js` is one). It is reported once at medium, and the matches
  inside it are listed at low.

## Development

No build step. After editing, press the reload button for the extension on
`chrome://extensions`.

```bash
node test/live.mjs axios/axios owner/repo   # scan real repositories from Node
node test/fixture.mjs path/to/folder        # scan a local folder
```
