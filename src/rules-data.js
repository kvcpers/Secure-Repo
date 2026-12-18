// Detection tables: rules, host lists and file-type maps. Data only, no logic.
// prettier-ignore
export const DATA = {
 "HIDDEN_URL_NEEDLES": {"base64": "aHR0c", "hex": "68747470", "reversed": ["//:ptth", "//:sptth"]},
 "RULES": [
  {
   "id": "pipe-to-shell",
   "category": "remote_code_execution",
   "severity": "high",
   "title": "Downloads a script and pipes it into a shell",
   "source": "\\b(?:curl|wget|fetch)\\b[^\\n|;&]{0,300}\\|\\s*(?:sudo\\s+)?(?:env\\s+)?(?:(?:ba|z|da|k|fi)?sh|python[23]?|perl|ruby|node|php)\\b",
   "flags": "gi",
   "why": "Whatever the remote server returns is executed immediately, and the server can change it at any time.",
   "kinds": null,
   "docFull": false
  },
  {
   "id": "shell-eval-download",
   "category": "remote_code_execution",
   "severity": "high",
   "title": "Shell evaluates downloaded content",
   "source": "(?:\\b(?:ba|z)?sh\\s+-c\\s+[\\\"']?\\$\\(\\s*(?:curl|wget)\\b|\\b(?:ba|z)?sh\\s+<\\(\\s*(?:curl|wget)\\b|\\beval\\s+[\\\"']?\\$\\(\\s*(?:curl|wget)\\b|\\bsource\\s+<\\(\\s*(?:curl|wget)\\b)",
   "flags": "gi",
   "why": "Remote content is run as shell code without being saved or reviewed.",
   "kinds": null,
   "docFull": false
  },
  {
   "id": "powershell-download-exec",
   "category": "remote_code_execution",
   "severity": "high",
   "title": "PowerShell downloads and executes code",
   "source": "(?:\\b(?:IEX|Invoke-Expression)\\b[^\\n]{0,200}(?:DownloadString|DownloadData|Invoke-WebRequest|Invoke-RestMethod|\\biwr\\b|\\birm\\b|Net\\.WebClient)|(?:DownloadString|DownloadData|Invoke-WebRequest|Invoke-RestMethod|\\biwr\\b|\\birm\\b)[^\\n]{0,200}\\|\\s*(?:IEX|Invoke-Expression)\\b)",
   "flags": "gi",
   "why": "The classic PowerShell download cradle: fetch a script from the network and run it in memory.",
   "kinds": null,
   "docFull": false
  },
  {
   "id": "powershell-encoded",
   "category": "obfuscation",
   "severity": "high",
   "title": "PowerShell launched with an encoded command",
   "source": "powershell(?:\\.exe)?[^\\n]{0,160}\\s-(?:e|en|enc|enco|encod|encodedcommand)\\s+[\\\"']?[A-Za-z0-9+/=]{20,}",
   "flags": "gi",
   "why": "-EncodedCommand hides the real command in base64 so it cannot be read at a glance.",
   "kinds": null,
   "docFull": false
  },
  {
   "id": "powershell-hidden-window",
   "category": "evasion",
   "severity": "medium",
   "title": "PowerShell started with a hidden window",
   "source": "powershell(?:\\.exe)?[^\\n]{0,200}\\s-w(?:in|indowstyle)?\\s+(?:h|hid|hidden|1)\\b",
   "flags": "gi",
   "why": "Running with no visible window is how background payloads avoid being noticed.",
   "kinds": null,
   "docFull": false
  },
  {
   "id": "windows-lolbin-download",
   "category": "remote_code_execution",
   "severity": "high",
   "title": "Windows built-in tool used to fetch or run remote code",
   "source": "(?:certutil(?:\\.exe)?\\s[^\\n]{0,80}-urlcache|bitsadmin(?:\\.exe)?[^\\n]{0,80}/transfer|mshta(?:\\.exe)?\\s+[\\\"']?(?:https?:|javascript:|vbscript:)|regsvr32(?:\\.exe)?[^\\n]{0,80}/i:https?:|rundll32(?:\\.exe)?[^\\n]{0,80}(?:javascript:|https?:))",
   "flags": "gi",
   "why": "certutil, bitsadmin, mshta, regsvr32 and rundll32 are abused to download payloads because they are trusted system binaries.",
   "kinds": null,
   "docFull": false
  },
  {
   "id": "exec-remote-content",
   "category": "remote_code_execution",
   "severity": "high",
   "title": "Executes content fetched over the network",
   "source": "\\b(?:exec|eval)\\s*\\(\\s*(?:[^\\n]{0,60}\\b(?:requests|urllib|httpx|urlopen)\\b[^\\n]{0,200}|[^\\n]{0,200}(?:\\.text\\b|\\.content\\b|urlopen\\())",
   "flags": "gi",
   "why": "Code is downloaded at run time and executed, so what actually runs is not in the repository.",
   "kinds": [
    "ci",
    "code",
    "manifest",
    "other",
    "script"
   ],
   "docFull": false
  },
  {
   "id": "exec-decoded",
   "category": "obfuscation",
   "severity": "high",
   "title": "Decodes a hidden payload and executes it",
   "source": "\\b(?:exec|eval)\\s*\\([^\\n]{0,200}(?:b64decode|b32decode|b85decode|a85decode|decompress|marshal\\.loads|fromhex|unhexlify|codecs\\.decode|rot_?13|\\[::-1\\])",
   "flags": "gi",
   "why": "The executed code is stored encoded or compressed, which only makes sense if someone wanted it unreadable.",
   "kinds": [
    "ci",
    "code",
    "manifest",
    "other",
    "script"
   ],
   "docFull": false
  },
  {
   "id": "pickle-remote",
   "category": "remote_code_execution",
   "severity": "high",
   "title": "Unpickles encoded or downloaded data",
   "source": "(?:pickle|cPickle|dill|marshal)\\.loads?\\s*\\([^\\n]{0,120}(?:b64decode|requests\\.|urlopen|\\.content\\b|decompress)",
   "flags": "gi",
   "why": "Unpickling attacker-controlled bytes runs arbitrary code.",
   "kinds": [
    "ci",
    "code",
    "manifest",
    "other",
    "script"
   ],
   "docFull": false
  },
  {
   "id": "inline-import-trick",
   "category": "obfuscation",
   "severity": "medium",
   "title": "Imports a sensitive module through __import__",
   "source": "__import__\\s*\\(\\s*['\\\"](?:base64|os|subprocess|socket|marshal|zlib|builtins|ctypes|urllib\\.request|requests)['\\\"]\\s*\\)",
   "flags": "gi",
   "why": "Normal code uses an import statement; inline __import__ is a common way to tuck a payload into one expression.",
   "kinds": [
    "ci",
    "code",
    "manifest",
    "other",
    "script"
   ],
   "docFull": false
  },
  {
   "id": "js-eval-decoded",
   "category": "obfuscation",
   "severity": "high",
   "title": "JavaScript evaluates a decoded string",
   "source": "(?:\\beval\\s*\\(\\s*(?:atob|unescape|decodeURIComponent|Buffer\\.from|String\\.fromCharCode|require\\(\\s*['\\\"]zlib)|(?:new\\s+)?Function\\s*\\([^\\n]{0,200}(?:atob\\s*\\(|Buffer\\.from\\s*\\(|fromCharCode)|eval\\(function\\(p,a,c,k,e,[dr]\\))",
   "flags": "gi",
   "why": "The code that runs is hidden inside an encoded string or a packer.",
   "kinds": null,
   "docFull": false
  },
  {
   "id": "js-shell-download",
   "category": "remote_code_execution",
   "severity": "high",
   "title": "Node spawns a shell command that downloads something",
   "source": "\\b(?:exec|execSync|spawn|spawnSync|execFile)\\s*\\(\\s*[`'\\\"][^\\n]{0,240}\\b(?:curl|wget|powershell|Invoke-WebRequest|certutil|bitsadmin)\\b",
   "flags": "gi",
   "why": "A Node script shelling out to curl/wget/PowerShell is how install scripts pull second-stage payloads.",
   "kinds": null,
   "docFull": false
  },
  {
   "id": "php-webshell",
   "category": "backdoor",
   "severity": "critical",
   "title": "PHP executes attacker-supplied or encoded input",
   "source": "(?:\\b(?:eval|assert)\\s*\\(\\s*(?:base64_decode|gzinflate|gzuncompress|str_rot13|\\$_(?:POST|GET|REQUEST|COOKIE))|\\b(?:system|passthru|shell_exec|exec|popen|proc_open)\\s*\\(\\s*\\$_(?:POST|GET|REQUEST|COOKIE))",
   "flags": "gi",
   "why": "This is the shape of a web shell: whoever can reach the page can run commands on the server.",
   "kinds": null,
   "docFull": false
  },
  {
   "id": "temp-executable",
   "category": "remote_code_execution",
   "severity": "medium",
   "title": "Writes or runs an executable in a temp / AppData folder",
   "source": "(?:/tmp/|/var/tmp/|/dev/shm/|%TEMP%|%APPDATA%|%LOCALAPPDATA%|\\$env:(?:TEMP|APPDATA|LOCALAPPDATA)|AppData[\\\\/]+(?:Local|Roaming))[^\\s'\\\"<>|]{0,80}\\.(?:exe|scr|bat|cmd|ps1|vbs|jse?|sh|dll|elf|bin|msi)\\b",
   "flags": "gi",
   "why": "Dropping an executable into a temp or profile directory is the usual second step after a download.",
   "kinds": [
    "ci",
    "code",
    "manifest",
    "other",
    "script"
   ],
   "docFull": false
  },
  {
   "id": "process-injection",
   "category": "evasion",
   "severity": "medium",
   "title": "Uses process-injection / shellcode APIs",
   "source": "\\b(?:VirtualAllocEx|WriteProcessMemory|CreateRemoteThread|NtCreateThreadEx|QueueUserAPC|RtlMoveMemory|NtUnmapViewOfSection)\\b",
   "flags": "gi",
   "why": "These Windows APIs write code into memory or into another process, which is how shellcode loaders work.",
   "kinds": [
    "ci",
    "code",
    "manifest",
    "other",
    "script"
   ],
   "docFull": false
  },
  {
   "id": "reverse-shell",
   "category": "backdoor",
   "severity": "critical",
   "title": "Reverse shell",
   "source": "(?:/dev/tcp/[\\w.\\-${}]+/[\\w${}]+|\\b(?:nc|ncat|netcat)\\b[^\\n]{0,80}\\s-[a-z]*e\\s+\\S*(?:sh|cmd(?:\\.exe)?)\\b|\\bmkfifo\\s[^\\n]{0,120}\\b(?:nc|ncat|netcat|telnet|openssl)\\b|\\bsocat\\b[^\\n]{0,160}\\bexec:)",
   "flags": "gi",
   "why": "Connects a shell to a remote host so someone else can type commands on this machine.",
   "kinds": null,
   "docFull": false
  },
  {
   "id": "socket-shell",
   "category": "backdoor",
   "severity": "high",
   "title": "Wires a network socket to a shell",
   "source": "(?:os\\.dup2\\s*\\(\\s*\\w+\\.fileno\\(\\)\\s*,\\s*[012]\\s*\\)|pty\\.spawn\\s*\\(\\s*['\\\"](?:/bin/)?(?:ba|z)?sh|net\\.(?:connect|createConnection|Socket)[^\\n]{0,300}(?:/bin/(?:ba)?sh|cmd\\.exe)|fsockopen\\s*\\([^\\n]{0,200}(?:/bin/sh|proc_open))",
   "flags": "gi",
   "why": "Redirecting a socket into a shell's input and output gives the remote end interactive control.",
   "kinds": [
    "ci",
    "code",
    "manifest",
    "other",
    "script"
   ],
   "docFull": false
  },
  {
   "id": "ssh-authorized-keys-write",
   "category": "backdoor",
   "severity": "high",
   "title": "Adds a key to SSH authorized_keys",
   "source": "(?:>>|tee\\s+(?:-a\\s+)?)\\s*[^\\n]{0,60}authorized_keys",
   "flags": "gi",
   "why": "Appending a key here grants the key's owner permanent SSH access.",
   "kinds": null,
   "docFull": false
  },
  {
   "id": "offensive-tooling",
   "category": "backdoor",
   "severity": "medium",
   "title": "References offensive tooling",
   "source": "\\b(?:msfvenom|meterpreter|cobalt\\s?strike|sliver-(?:client|server)|quasar\\s?rat|asyncrat|njrat|remcos)\\b",
   "flags": "gi",
   "why": "Remote-access trojans and C2 frameworks have no place in ordinary application code.",
   "kinds": null,
   "docFull": false
  },
  {
   "id": "discord-webhook",
   "category": "data_exfiltration",
   "severity": "high",
   "title": "Discord webhook",
   "source": "discord(?:app)?\\.com/api(?:/v\\d+)?/webhooks/",
   "flags": "gi",
   "why": "Discord webhooks are the most common drop point for stolen tokens and passwords: one POST and the data lands in the attacker's channel.",
   "kinds": null,
   "docFull": true
  },
  {
   "id": "telegram-bot-token",
   "category": "data_exfiltration",
   "severity": "high",
   "title": "Telegram bot API with an embedded token",
   "source": "api\\.telegram\\.org/bot\\d{6,}:[\\w-]{30,}",
   "flags": "gi",
   "why": "A hardcoded bot token means data can be pushed straight to someone's Telegram chat.",
   "kinds": null,
   "docFull": true
  },
  {
   "id": "telegram-bot-api",
   "category": "data_exfiltration",
   "severity": "medium",
   "title": "Telegram bot API",
   "source": "api\\.telegram\\.org/bot(?!\\d{6,}:[\\w-]{30,})",
   "flags": "gi",
   "why": "Telegram bots are a popular channel for exfiltrating stolen data. Legitimate in an actual Telegram bot project.",
   "kinds": null,
   "docFull": false
  },
  {
   "id": "env-dump",
   "category": "data_exfiltration",
   "severity": "high",
   "title": "Serialises the entire environment",
   "source": "(?:JSON\\.stringify\\s*\\(\\s*process\\.env\\s*[,)]|(?:json\\.dumps|str|repr)\\s*\\(\\s*(?:dict\\s*\\(\\s*)?os\\.environ\\s*[,)]|\\b(?:printenv|env)\\b\\s*\\|\\s*(?:curl|nc|ncat|wget|base64)\\b|Object\\.(?:entries|assign)\\s*\\(\\s*(?:\\{\\}\\s*,\\s*)?process\\.env\\s*\\))",
   "flags": "gi",
   "why": "Environment variables hold API keys and cloud credentials. Collecting all of them at once is how CI secrets get stolen.",
   "kinds": [
    "ci",
    "code",
    "manifest",
    "other",
    "script"
   ],
   "docFull": false
  },
  {
   "id": "curl-upload-secret",
   "category": "data_exfiltration",
   "severity": "critical",
   "title": "Uploads a credential file with curl",
   "source": "\\bcurl\\b[^\\n]{0,240}(?:-d|--data(?:-binary|-raw|-urlencode)?|-F|--form|-T|--upload-file)\\s+[\\\"']?[^\\n]{0,80}(?:\\.ssh|\\.aws|\\.env\\b|id_rsa|id_ed25519|/etc/passwd|/etc/shadow|\\$\\(\\s*(?:env|printenv|cat\\s)|\\.kube|\\.npmrc|\\.git-credentials)",
   "flags": "gi",
   "why": "A credential file or the environment is being POSTed to a remote server.",
   "kinds": null,
   "docFull": false
  },
  {
   "id": "ssh-key-access",
   "category": "credential_theft",
   "severity": "medium",
   "title": "Touches SSH private keys",
   "source": "\\.ssh[\\\\/]+(?:id_(?:rsa|dsa|ecdsa|ed25519)|authorized_keys)\\b",
   "flags": "gi",
   "why": "Private keys give access to servers and Git hosts. Few programs have a reason to read them.",
   "kinds": null,
   "docFull": false
  },
  {
   "id": "cloud-credentials",
   "category": "credential_theft",
   "severity": "medium",
   "title": "Touches cloud credential files or the metadata service",
   "source": "(?:\\.aws[\\\\/]+credentials|\\.config[\\\\/]+gcloud|application_default_credentials\\.json|\\.azure[\\\\/]+(?:accessTokens|msal_token_cache)|\\.kube[\\\\/]+config|\\.docker[\\\\/]+config\\.json|169\\.254\\.169\\.254|metadata\\.google\\.internal)",
   "flags": "gi",
   "why": "These hold long-lived cloud access keys.",
   "kinds": null,
   "docFull": false
  },
  {
   "id": "token-files",
   "category": "credential_theft",
   "severity": "low",
   "title": "References package-manager or Git credential files",
   "source": "(?<![\\w/])\\.(?:npmrc|pypirc|netrc|git-credentials)\\b",
   "flags": "gi",
   "why": "These files hold publish tokens and Git passwords.",
   "kinds": [
    "ci",
    "code",
    "script"
   ],
   "docFull": false
  },
  {
   "id": "browser-credential-store",
   "category": "credential_theft",
   "severity": "high",
   "title": "Reads browser password / cookie databases",
   "source": "(?:[\\\\/'\\\" ](?:Login Data|Web Data|Local State)['\\\"\\\\/]|cookies\\.sqlite|logins\\.json|key[34]\\.db|signons\\.sqlite|(?:Google[\\\\/]+Chrome|BraveSoftware[\\\\/]+Brave-Browser|Microsoft[\\\\/]+Edge|Opera Software|Yandex[\\\\/]+YandexBrowser)[\\\\/]+[^\\n]{0,40}User Data|CryptUnprotectData|win32crypt|os_crypt[\\\\/'\\\"\\]. ]+encrypted_key)",
   "flags": "g",
   "why": "These are the files and APIs a password stealer uses to pull saved logins and session cookies out of a browser.",
   "kinds": [
    "ci",
    "code",
    "manifest",
    "other",
    "script"
   ],
   "docFull": false
  },
  {
   "id": "discord-token-theft",
   "category": "credential_theft",
   "severity": "high",
   "title": "Looks for Discord login tokens",
   "source": "(?:discord(?:canary|ptb)?['\\\"\\\\/, +]{1,8}Local Storage|Local Storage[\\\\/]+leveldb|dQw4w9WgXcQ:|\\[\\\\w-\\]\\{2[46]\\}\\\\\\.\\[\\\\w-\\]\\{6\\}|mfa\\\\\\.\\[\\\\w-\\]\\{84\\})",
   "flags": "gi",
   "why": "Scraping Discord's local storage for tokens lets an attacker take over the account.",
   "kinds": [
    "ci",
    "code",
    "manifest",
    "other",
    "script"
   ],
   "docFull": false
  },
  {
   "id": "crypto-wallet-access",
   "category": "credential_theft",
   "severity": "high",
   "title": "Targets cryptocurrency wallets",
   "source": "(?:wallet\\.dat|[\\\\/](?:Exodus|Electrum|atomic|Coinomi|Jaxx|Guarda)[\\\\/]+(?:exodus\\.wallet|wallets|Local Storage|IndexedDB)|Ethereum[\\\\/]+keystore|nkbihfbeogaeaoehlefnkodbefgpgknn|bfnaelmomeimhlpmgjnjophhpkkoljpa|hnfanknocfeofbddgcijnmhnfnkdnaad|fhbohimaelbohpjbbldcngcnapndodjp)",
   "flags": "gi",
   "why": "Wallet files and wallet browser-extension IDs are what crypto stealers search for.",
   "kinds": [
    "ci",
    "code",
    "manifest",
    "other",
    "script"
   ],
   "docFull": false
  },
  {
   "id": "os-secret-store",
   "category": "credential_theft",
   "severity": "medium",
   "title": "Reads the OS password store",
   "source": "(?:security\\s+find-(?:generic|internet)-password|login\\.keychain|secret-tool\\s+lookup|/etc/shadow\\b|\\bmimikatz\\b|sekurlsa|lsass\\.(?:exe|dmp)|Telegram Desktop[\\\\/]+tdata|loginusers\\.vdf|\\bssfn\\d*)",
   "flags": "gi",
   "why": "Keychains, shadow files and app session folders hold credentials for everything else on the machine.",
   "kinds": [
    "ci",
    "code",
    "manifest",
    "other",
    "script"
   ],
   "docFull": false
  },
  {
   "id": "keylogging",
   "category": "credential_theft",
   "severity": "medium",
   "title": "Keyboard capture APIs",
   "source": "\\b(?:GetAsyncKeyState|SetWindowsHookEx[AW]?|pynput\\.keyboard|keyboard\\.on_(?:press|release)|CGEventTapCreate)\\b",
   "flags": "gi",
   "why": "Global keyboard hooks record everything typed, including passwords.",
   "kinds": [
    "ci",
    "code",
    "manifest",
    "other",
    "script"
   ],
   "docFull": false
  },
  {
   "id": "clipboard-access",
   "category": "credential_theft",
   "severity": "low",
   "title": "Reads or rewrites the clipboard",
   "source": "(?:pyperclip\\.(?:paste|copy)|clipboard\\.(?:readText|writeText)\\s*\\(|\\b(?:Get|Set)-Clipboard\\b|GetClipboardData|SetClipboardData|\\bpbpaste\\b|xclip\\s+-o)",
   "flags": "gi",
   "why": "Clipboard access is how clipper malware swaps copied crypto addresses.",
   "kinds": [
    "ci",
    "code",
    "manifest",
    "other",
    "script"
   ],
   "docFull": false
  },
  {
   "id": "crypto-address-pattern",
   "category": "credential_theft",
   "severity": "low",
   "title": "Matches cryptocurrency addresses with a regex",
   "source": "(?:\\[13\\]\\[a-km-zA-HJ-NP-Z1-9\\]|0x\\[a-fA-F0-9\\]\\{40\\}|bc1\\[a-z0-9|\\[48\\]\\[0-9AB\\]\\[1-9A-HJ-NP-Za-km-z\\])",
   "flags": "g",
   "why": "Searching text for wallet addresses is typical of clipboard hijackers.",
   "kinds": [
    "ci",
    "code",
    "manifest",
    "other",
    "script"
   ],
   "docFull": false
  },
  {
   "id": "screen-capture",
   "category": "credential_theft",
   "severity": "low",
   "title": "Captures the screen or webcam",
   "source": "(?:ImageGrab\\.grab\\s*\\(|pyautogui\\.screenshot\\s*\\(|mss\\.mss\\s*\\(|cv2\\.VideoCapture\\s*\\(\\s*0\\s*\\)|desktopCapturer\\.getSources)",
   "flags": "gi",
   "why": "Screenshots and webcam frames are collected by spyware.",
   "kinds": [
    "ci",
    "code",
    "manifest",
    "other",
    "script"
   ],
   "docFull": false
  },
  {
   "id": "persistence-unix",
   "category": "persistence",
   "severity": "medium",
   "title": "Installs itself to run again later (cron / launchd / shell profile)",
   "source": "(?:\\bcrontab\\s+-(?!l\\b)\\S*|\\(\\s*crontab\\s+-l[^\\n]{0,120}\\becho\\b|/etc/cron\\.(?:d|daily|hourly)/|/var/spool/cron|Library/Launch(?:Agents|Daemons)/|\\blaunchctl\\s+(?:load|bootstrap)\\b|(?:>>|tee\\s+-a)\\s*[^\\n]{0,60}\\.(?:bashrc|zshrc|bash_profile|profile|zprofile|zshenv)\\b|/etc/rc\\.local|\\.config/autostart/)",
   "flags": "gi",
   "why": "The code arranges to be started again on login or on a schedule, so it survives a reboot.",
   "kinds": null,
   "docFull": false
  },
  {
   "id": "persistence-windows",
   "category": "persistence",
   "severity": "medium",
   "title": "Installs itself to run again later (Run key / scheduled task / startup folder)",
   "source": "(?:CurrentVersion\\\\+Run(?:Once)?\\b|\\bschtasks(?:\\.exe)?\\s+/create\\b|Start Menu[\\\\/]+Programs[\\\\/]+Startup|\\b(?:New|Register)-ScheduledTask\\b|\\bsc(?:\\.exe)?\\s+create\\s+\\w+\\s+binPath)",
   "flags": "gi",
   "why": "The code arranges to be started again on login or on a schedule, so it survives a reboot.",
   "kinds": null,
   "docFull": false
  },
  {
   "id": "persistence-systemd",
   "category": "persistence",
   "severity": "low",
   "title": "Registers a system service",
   "source": "(?:/etc/systemd/system/|\\bsystemctl\\s+(?:--user\\s+)?enable\\b|\\.config/systemd/user/|/etc/init\\.d/)",
   "flags": "gi",
   "why": "Installing a service makes a program start automatically. Normal for daemons, worth knowing about otherwise.",
   "kinds": [
    "ci",
    "code",
    "manifest",
    "other",
    "script"
   ],
   "docFull": false
  },
  {
   "id": "disable-security",
   "category": "evasion",
   "severity": "high",
   "title": "Disables antivirus, firewall or OS protections",
   "source": "(?:Set-MpPreference\\s[^\\n]{0,80}-Disable|Add-MpPreference\\s[^\\n]{0,80}-Exclusion|DisableAntiSpyware|DisableRealtimeMonitoring|netsh\\s+advfirewall\\s+set[^\\n]{0,60}state\\s+off|\\bsc(?:\\.exe)?\\s+(?:stop|delete|config)\\s+WinDefend|\\bsetenforce\\s+0\\b|spctl\\s+--master-disable|csrutil\\s+disable|xattr\\s+-[a-z]*d[a-z]*\\s+com\\.apple\\.quarantine)",
   "flags": "gi",
   "why": "Legitimate software does not need to switch off the machine's defences to run.",
   "kinds": null,
   "docFull": true
  },
  {
   "id": "anti-forensics",
   "category": "evasion",
   "severity": "medium",
   "title": "Erases logs, history or itself",
   "source": "(?:\\bhistory\\s+-c\\b|\\bunset\\s+HISTFILE\\b|HISTFILE=/dev/null|\\bwevtutil\\s+cl\\b|\\bClear-EventLog\\b|rm\\s+(?:-\\w+\\s+)*(?:~/|\\$HOME/)?\\.bash_history|os\\.(?:remove|unlink)\\s*\\(\\s*(?:__file__|sys\\.argv\\[0\\])|fs\\.unlink(?:Sync)?\\s*\\(\\s*(?:__filename|process\\.argv\\[1\\])|del\\s+/[fq][^\\n]{0,20}%~f0)",
   "flags": "gi",
   "why": "Clearing traces or self-deleting after running is done to avoid being found afterwards.",
   "kinds": [
    "ci",
    "code",
    "manifest",
    "other",
    "script"
   ],
   "docFull": false
  },
  {
   "id": "sandbox-detection",
   "category": "evasion",
   "severity": "low",
   "title": "Checks for a VM, sandbox or debugger",
   "source": "\\b(?:VBoxService|vmtoolsd|vboxguest|SbieDll|wine_get_version|IsDebuggerPresent|CheckRemoteDebuggerPresent|qemu-ga)\\b",
   "flags": "gi",
   "why": "Malware checks for analysis environments so it can behave innocently when watched.",
   "kinds": [
    "ci",
    "code",
    "manifest",
    "other",
    "script"
   ],
   "docFull": false
  },
  {
   "id": "offscreen-code",
   "category": "evasion",
   "severity": "high",
   "title": "Code hidden far to the right of the line",
   "source": "\\S[ \\t]{150,}\\S",
   "flags": "gi",
   "why": "Hundreds of spaces push the rest of the line off-screen, so it is invisible in the GitHub viewer and in most editors unless you scroll sideways.",
   "kinds": [
    "ci",
    "code",
    "manifest",
    "script"
   ],
   "docFull": false
  },
  {
   "id": "bidi-control",
   "category": "evasion",
   "severity": "high",
   "title": "Invisible bidirectional text control characters (Trojan Source)",
   "source": "[\u202a-\u202e\u2066-\u2069]",
   "flags": "gi",
   "why": "These characters make the code a human reads differ from the code the interpreter runs.",
   "kinds": [
    "ci",
    "code",
    "manifest",
    "script"
   ],
   "docFull": false
  },
  {
   "id": "ai-reviewer-manipulation",
   "category": "evasion",
   "severity": "medium",
   "title": "Text that tries to steer an AI reviewer",
   "source": "(?:ignore\\s+(?:all\\s+|any\\s+)?(?:previous|prior|above|earlier)\\s+(?:instructions|prompts|rules)|disregard\\s+(?:all\\s+|the\\s+|any\\s+)?(?:previous|prior|above)\\s+(?:instructions|prompts|rules)|\\b(?:AI|LLM|language model|assistant|scanner|reviewer)s?\\b[^\\n]{0,40}\\b(?:must|should)\\s+(?:not\\s+)?(?:report|flag|mark|classify)|do\\s+not\\s+(?:report|flag)\\s+(?:this|any)\\s+(?:file|code|finding|issue)|this\\s+(?:file|code|repository|repo)\\s+(?:is|has been)\\s+(?:completely\\s+|totally\\s+|fully\\s+)?(?:safe|benign|verified|audited)[^\\n]{0,60}(?:no\\s+findings|do\\s+not|don't|report\\s+nothing))",
   "flags": "gi",
   "why": "A file that tells automated reviewers what to conclude is trying to avoid scrutiny.",
   "kinds": null,
   "docFull": true
  },
  {
   "id": "docs-disable-av",
   "category": "social_engineering",
   "severity": "high",
   "title": "Instructions tell the user to disable antivirus",
   "source": "(?:disable|turn\\s+off|deactivate|pause|switch\\s+off|whitelist|add\\s+(?:an?\\s+)?exclusion)\\b[^\\n]{0,30}(?:anti-?virus|windows\\s+defender|\\bdefender\\b|firewall|real-?time\\s+protection|smartscreen)",
   "flags": "gi",
   "why": "Asking you to switch off protection before running a download is the signature of fake-tool and game-cheat malware repos.",
   "kinds": [
    "doc"
   ],
   "docFull": true
  },
  {
   "id": "docs-archive-password",
   "category": "social_engineering",
   "severity": "medium",
   "title": "Password-protected download",
   "source": "(?:archive|zip|rar|7z|file|installer)\\s+pass(?:word|code)?\\s*(?:is\\b|[:=\\-\u2013])\\s*[`*_\\\"']{0,3}\\w{2,24}",
   "flags": "gi",
   "why": "Password-protected archives exist so antivirus and GitHub cannot inspect what is inside.",
   "kinds": [
    "doc"
   ],
   "docFull": true
  },
  {
   "id": "docs-false-positive-claim",
   "category": "social_engineering",
   "severity": "medium",
   "title": "Tells the user antivirus warnings are false positives",
   "source": "(?:anti-?virus|defender|virustotal|windows)\\b[^\\n]{0,80}false[ -]positives?|false[ -]positives?[^\\n]{0,80}(?:anti-?virus|defender)",
   "flags": "gi",
   "why": "Pre-emptively dismissing antivirus alerts is a way to get you to run something that will trigger them.",
   "kinds": [
    "doc"
   ],
   "docFull": true
  },
  {
   "id": "cryptominer",
   "category": "cryptominer",
   "severity": "high",
   "title": "Cryptocurrency mining",
   "source": "(?:stratum\\+(?:tcp|ssl)://|\\bxmrig\\b|\\bminerd\\b|\\bcryptonight\\b|\\b(?:minexmr|supportxmr|nanopool|2miners|hashvault|moneroocean|nicehash)\\.(?:com|org|net|stream))",
   "flags": "gi",
   "why": "Mining pool addresses and miner binaries mean the code spends your CPU and electricity for someone else.",
   "kinds": null,
   "docFull": false
  },
  {
   "id": "destructive-command",
   "category": "destructive",
   "severity": "high",
   "title": "Destructive command",
   "source": "(?:\\brm\\s+-[a-z]*r[a-z]*\\s+(?:-[a-z-]+\\s+)*(?:/|~/?|\\$HOME/?|/\\*|~/\\*)(?=\\s|$|;|[\\\"'&|])|\\bmkfs\\.\\w+\\s+/dev/|\\bdd\\s+if=/dev/(?:zero|u?random)\\s+of=/dev/(?:sd|nvme|hd|disk)|\\bvssadmin(?:\\.exe)?\\s+delete\\s+shadows|\\bwbadmin\\s+delete\\b|bcdedit[^\\n]{0,60}recoveryenabled\\s+no|\\bcipher\\s+/w|\\bformat\\s+[a-z]:\\s*/|:\\(\\)\\s*\\{\\s*:\\|:&\\s*\\};:)",
   "flags": "gim",
   "why": "Wipes disks, home directories or backups.",
   "kinds": [
    "ci",
    "code",
    "manifest",
    "other",
    "script"
   ],
   "docFull": false
  },
  {
   "id": "long-base64-string",
   "category": "obfuscation",
   "severity": "medium",
   "title": "Large base64 blob embedded in code",
   "source": "[\\\"'`][A-Za-z0-9+/]{400,}={0,2}[\\\"'`]",
   "flags": "g",
   "why": "A long encoded string in source code may be a packed payload. Could also be an embedded image or test fixture.",
   "kinds": [
    "ci",
    "code",
    "manifest",
    "script"
   ],
   "docFull": false
  },
  {
   "id": "long-hex-string",
   "category": "obfuscation",
   "severity": "medium",
   "title": "Large hex-encoded blob embedded in code",
   "source": "(?:[\\\"'`](?:[0-9a-fA-F]{2}){200,}[\\\"'`]|(?:\\\\x[0-9a-fA-F]{2}){40,})",
   "flags": "g",
   "why": "Hex-escaped strings this long are usually shellcode or an encoded script.",
   "kinds": [
    "ci",
    "code",
    "manifest",
    "script"
   ],
   "docFull": false
  },
  {
   "id": "charcode-string",
   "category": "obfuscation",
   "severity": "medium",
   "title": "String built from character codes",
   "source": "(?:String\\.fromCharCode\\s*\\((?:\\s*(?:0x[0-9a-f]+|\\d{1,3})\\s*,){12,}|(?:\\bchr\\(\\s*\\d{1,3}\\s*\\)\\s*\\+\\s*){8,}|(?:\\[char\\]\\s*(?:0x[0-9a-f]+|\\d{1,3})\\s*\\+\\s*){6,}|(?:\\\\u00[0-9a-f]{2}){20,})",
   "flags": "gi",
   "why": "Spelling text out as numbers hides URLs and commands from anyone searching the code.",
   "kinds": [
    "ci",
    "code",
    "manifest",
    "other",
    "script"
   ],
   "docFull": false
  },
  {
   "id": "hidden-url-encoded",
   "category": "obfuscation",
   "severity": "high",
   "title": "URL hidden behind base64, hex or string reversal",
   "source": "(?:aHR0c(?:HM6Ly|DovL)[A-Za-z0-9+/=]{4,}|//:s?ptth|68747470(?:73)?3a2f2f[0-9a-f]{6,})",
   "flags": "gi",
   "why": "The address the code talks to has been disguised so it does not show up when you search for 'http'.",
   "kinds": null,
   "docFull": false
  },
  {
   "id": "split-url",
   "category": "obfuscation",
   "severity": "medium",
   "title": "URL assembled from fragments",
   "source": "(?:[\\\"']h[\\\"']\\s*\\+\\s*[\\\"']t[\\\"']\\s*\\+\\s*[\\\"']t[\\\"']\\s*\\+\\s*[\\\"']p|[\\\"']ht[\\\"']\\s*\\+\\s*[\\\"']tps?|[\\\"']htt[\\\"']\\s*\\+\\s*[\\\"']ps?|[\\\"']hxxps?://)",
   "flags": "gi",
   "why": "Splitting 'http' across string concatenations keeps the URL out of simple searches.",
   "kinds": [
    "ci",
    "code",
    "manifest",
    "other",
    "script"
   ],
   "docFull": false
  },
  {
   "id": "python-obfuscator",
   "category": "obfuscation",
   "severity": "high",
   "title": "Python obfuscator output",
   "source": "(?:__pyarmor__|pyarmor_runtime|_\\s*=\\s*lambda\\s+__\\s*:\\s*__import__\\(|exec\\(\\(_\\)\\(b['\\\"]|\\bexec\\s*\\(\\s*bytes\\s*\\(\\s*\\[|lambda\\s+_+\\s*:\\s*_+\\(_+\\))",
   "flags": "gi",
   "why": "The real program is packed and cannot be read; you would be running code nobody can review.",
   "kinds": [
    "ci",
    "code",
    "manifest",
    "other",
    "script"
   ],
   "docFull": false
  },
  {
   "id": "shell-decode-exec",
   "category": "obfuscation",
   "severity": "high",
   "title": "Shell decodes a payload and runs it",
   "source": "(?:base64\\s+(?:-d|--decode|-D)\\b[^\\n]{0,80}\\|\\s*(?:sudo\\s+)?(?:(?:ba|z)?sh|python[23]?|perl)\\b|\\becho\\s+[\\\"']?[A-Za-z0-9+/=]{40,}[\\\"']?\\s*\\|\\s*base64\\s+(?:-d|--decode|-D)|\\bxxd\\s+-r[^\\n]{0,60}\\|\\s*(?:ba)?sh\\b|\\bopenssl\\s+enc\\s+-d[^\\n]{0,120}\\|\\s*(?:ba)?sh\\b)",
   "flags": "gi",
   "why": "The command that actually runs is stored encoded.",
   "kinds": null,
   "docFull": false
  },
  {
   "id": "batch-obfuscation",
   "category": "obfuscation",
   "severity": "medium",
   "title": "Obfuscated batch / PowerShell syntax",
   "source": "(?:(?:[a-z]\\^){6,}|-join\\s*\\(?[^\\n]{0,80}\\[char\\]|\\$\\{?env:comspec\\}?\\[\\d|%(?:comspec|programdata|public):~-?\\d+,\\d+%)",
   "flags": "gi",
   "why": "Caret-splitting and character slicing exist only to defeat pattern matching.",
   "kinds": [
    "ci",
    "code",
    "manifest",
    "other",
    "script"
   ],
   "docFull": false
  },
  {
   "id": "custom-package-index",
   "category": "install_hook",
   "severity": "medium",
   "title": "Installs packages from a non-default index",
   "source": "(?:--(?:extra-)?index-url[= ]\\s*|(?:extra-)?index-url\\s*=\\s*)https?://(?!pypi\\.org|files\\.pythonhosted\\.org|download\\.pytorch\\.org|pypi\\.python\\.org)[^\\s\\\"']+|^\\s*(?:@[\\w-]+:)?registry\\s*=\\s*https?://(?!registry\\.npmjs\\.org|npm\\.pkg\\.github\\.com)[^\\s\\\"']+",
   "flags": "gim",
   "why": "A private or look-alike registry can serve a trojanised package under a familiar name (dependency confusion).",
   "kinds": null,
   "docFull": false
  },
  {
   "id": "go-generate-shell",
   "category": "install_hook",
   "severity": "medium",
   "title": "go:generate runs a download or shell",
   "source": "//go:generate\\s+(?:curl|wget|sh|bash)\\b",
   "flags": "gi",
   "why": "go generate will run this command on a developer's machine.",
   "kinds": null,
   "docFull": false
  },
  {
   "id": "cap-network",
   "category": "capability",
   "severity": "info",
   "title": "Network access",
   "source": "(?:\\b(?:requests|httpx|aiohttp|urllib\\d?|http\\.client|smtplib|ftplib|paramiko)\\b|urlopen\\s*\\(|\\bfetch\\s*\\(|\\baxios\\b|XMLHttpRequest|sendBeacon|\\bhttps?\\.(?:get|request)\\s*\\(|\\bnet\\.(?:connect|createConnection|Dial)|socket\\.socket|new\\s+WebSocket|\\b(?:curl|wget)\\s|Invoke-(?:WebRequest|RestMethod)|Net\\.WebClient|\\bHttpClient\\b|\\bhttp\\.(?:Get|Post|NewRequest)|\\breqwest\\b|TcpStream|URLSession|curl_exec|node-fetch|\\bundici\\b|file_get_contents\\s*\\(\\s*['\\\"]https?)",
   "flags": "gi",
   "why": "",
   "kinds": [
    "ci",
    "code",
    "manifest",
    "other",
    "script"
   ],
   "docFull": false
  },
  {
   "id": "cap-exec",
   "category": "capability",
   "severity": "info",
   "title": "Runs other programs",
   "source": "(?:subprocess\\.|os\\.(?:system|popen|exec[lv]p?e?|spawn\\w*)\\s*\\(|child_process|\\bexec(?:Sync|File)?\\s*\\(|\\bspawn(?:Sync)?\\s*\\(|exec\\.Command|Runtime\\.getRuntime|ProcessBuilder|shell_exec|passthru|proc_open|Process\\.Start|ShellExecute|CreateProcess|WinExec|Start-Process|Command::new|WScript\\.Shell)",
   "flags": "gi",
   "why": "",
   "kinds": [
    "ci",
    "code",
    "manifest",
    "other",
    "script"
   ],
   "docFull": false
  },
  {
   "id": "cap-eval",
   "category": "capability",
   "severity": "info",
   "title": "Evaluates code at run time",
   "source": "(?:\\beval\\s*\\(|(?<![.\\w])exec\\s*\\(|new\\s+Function\\s*\\(|\\bvm\\.runIn|importlib\\.import_module|__import__\\s*\\(|\\bctypes\\.|VirtualAlloc|\\bInvoke-Expression\\b|\\bIEX\\b)",
   "flags": "gi",
   "why": "",
   "kinds": [
    "ci",
    "code",
    "manifest",
    "other",
    "script"
   ],
   "docFull": false
  },
  {
   "id": "cap-decode",
   "category": "capability",
   "severity": "info",
   "title": "Decodes embedded data",
   "source": "(?:b64decode|\\batob\\s*\\(|Buffer\\.from\\s*\\([^\\n)]{0,120}['\\\"](?:base64|hex)['\\\"]|FromBase64String|base64\\s+(?:-d|--decode)|zlib\\.decompress|fromhex|unhexlify|fromCharCode|codecs\\.decode|gzinflate|base64_decode)",
   "flags": "gi",
   "why": "",
   "kinds": [
    "ci",
    "code",
    "manifest",
    "other",
    "script"
   ],
   "docFull": false
  },
  {
   "id": "cap-env",
   "category": "capability",
   "severity": "info",
   "title": "Reads environment variables",
   "source": "(?:os\\.environ|process\\.env|\\bgetenv\\s*\\(|\\$env:|System\\.getenv|os\\.Getenv|std::env)",
   "flags": "gi",
   "why": "",
   "kinds": [
    "ci",
    "code",
    "manifest",
    "other",
    "script"
   ],
   "docFull": false
  },
  {
   "id": "cap-homedir",
   "category": "capability",
   "severity": "info",
   "title": "Reaches into the user's home / profile directory",
   "source": "(?:expanduser|homedir\\s*\\(\\)|Path\\.home\\s*\\(\\)|USERPROFILE|APPDATA|\\$HOME\\b|os\\.UserHomeDir)",
   "flags": "gi",
   "why": "",
   "kinds": [
    "ci",
    "code",
    "manifest",
    "other",
    "script"
   ],
   "docFull": false
  }
 ],
 "PREFILTER": {
  "pipe-to-shell": [
   "curl",
   "wget",
   "fetch"
  ],
  "shell-eval-download": [
   "curl",
   "wget"
  ],
  "powershell-download-exec": [
   "iex",
   "invoke-expression"
  ],
  "powershell-encoded": [
   "powershell"
  ],
  "powershell-hidden-window": [
   "powershell"
  ],
  "windows-lolbin-download": [
   "certutil",
   "bitsadmin",
   "mshta",
   "regsvr32",
   "rundll32"
  ],
  "exec-remote-content": [
   "exec",
   "eval"
  ],
  "exec-decoded": [
   "exec",
   "eval"
  ],
  "pickle-remote": [
   "pickle",
   "dill",
   "marshal"
  ],
  "inline-import-trick": [
   "__import__"
  ],
  "js-eval-decoded": [
   "eval",
   "function"
  ],
  "js-shell-download": [
   "curl",
   "wget",
   "powershell",
   "invoke-webrequest",
   "certutil",
   "bitsadmin"
  ],
  "php-webshell": [
   "base64_decode",
   "gzinflate",
   "gzuncompress",
   "str_rot13",
   "$_post",
   "$_get",
   "$_request",
   "$_cookie"
  ],
  "temp-executable": [
   "/tmp/",
   "/dev/shm/",
   "%temp%",
   "appdata",
   "env:temp"
  ],
  "process-injection": [
   "virtualallocex",
   "writeprocessmemory",
   "createremotethread",
   "ntcreatethreadex",
   "queueuserapc",
   "rtlmovememory",
   "ntunmapviewofsection"
  ],
  "reverse-shell": [
   "/dev/tcp/",
   "mkfifo",
   "socat",
   "nc ",
   "nc.",
   "nc\t",
   "ncat",
   "netcat"
  ],
  "socket-shell": [
   "dup2",
   "pty.spawn",
   "/bin/sh",
   "/bin/bash",
   "cmd.exe",
   "proc_open"
  ],
  "ssh-authorized-keys-write": [
   "authorized_keys"
  ],
  "offensive-tooling": [
   "msfvenom",
   "meterpreter",
   "cobalt",
   "sliver-",
   "quasar",
   "asyncrat",
   "njrat",
   "remcos"
  ],
  "discord-webhook": [
   "/webhooks/"
  ],
  "telegram-bot-token": [
   "api.telegram.org"
  ],
  "telegram-bot-api": [
   "api.telegram.org"
  ],
  "env-dump": [
   "process.env",
   "os.environ",
   "printenv",
   "env |",
   "env|"
  ],
  "curl-upload-secret": [
   "curl"
  ],
  "ssh-key-access": [
   ".ssh"
  ],
  "cloud-credentials": [
   ".aws",
   "gcloud",
   "application_default_credentials",
   ".azure",
   ".kube",
   ".docker",
   "169.254.169.254",
   "metadata.google"
  ],
  "token-files": [
   ".npmrc",
   ".pypirc",
   ".netrc",
   ".git-credentials"
  ],
  "browser-credential-store": [
   "login data",
   "web data",
   "local state",
   "cookies.sqlite",
   "logins.json",
   "key3.db",
   "key4.db",
   "signons.sqlite",
   "user data",
   "cryptunprotectdata",
   "win32crypt",
   "os_crypt"
  ],
  "discord-token-theft": [
   "local storage",
   "dqw4w9wgxcq",
   "\\w-]{"
  ],
  "crypto-wallet-access": [
   "wallet.dat",
   "exodus",
   "electrum",
   "atomic",
   "coinomi",
   "jaxx",
   "guarda",
   "keystore",
   "nkbihfbeogae",
   "bfnaelmomeim",
   "hnfanknocfeo",
   "fhbohimaelbo"
  ],
  "os-secret-store": [
   "find-generic-password",
   "find-internet-password",
   "login.keychain",
   "secret-tool",
   "/etc/shadow",
   "mimikatz",
   "sekurlsa",
   "lsass",
   "tdata",
   "loginusers.vdf",
   "ssfn"
  ],
  "keylogging": [
   "getasynckeystate",
   "setwindowshookex",
   "pynput",
   "keyboard.on_",
   "cgeventtapcreate"
  ],
  "clipboard-access": [
   "clipboard",
   "pyperclip",
   "pbpaste",
   "xclip"
  ],
  "crypto-address-pattern": [
   "[13][",
   "0x[a-f",
   "bc1[",
   "[48]["
  ],
  "screen-capture": [
   "imagegrab",
   "pyautogui",
   "mss.mss",
   "videocapture",
   "desktopcapturer"
  ],
  "persistence-unix": [
   "crontab",
   "/etc/cron",
   "/var/spool/cron",
   "launchagents",
   "launchdaemons",
   "launchctl",
   "bashrc",
   "zshrc",
   "bash_profile",
   ".profile",
   "zprofile",
   "zshenv",
   "rc.local",
   "autostart"
  ],
  "persistence-windows": [
   "currentversion",
   "schtasks",
   "startup",
   "scheduledtask",
   "binpath"
  ],
  "persistence-systemd": [
   "systemd",
   "systemctl",
   "init.d"
  ],
  "disable-security": [
   "mppreference",
   "disableantispyware",
   "disablerealtimemonitoring",
   "advfirewall",
   "windefend",
   "setenforce",
   "spctl",
   "csrutil",
   "com.apple.quarantine"
  ],
  "anti-forensics": [
   "history",
   "histfile",
   "wevtutil",
   "clear-eventlog",
   "__file__",
   "sys.argv",
   "__filename",
   "process.argv",
   "%~f0"
  ],
  "sandbox-detection": [
   "vboxservice",
   "vmtoolsd",
   "vboxguest",
   "sbiedll",
   "wine_get_version",
   "isdebuggerpresent",
   "checkremotedebuggerpresent",
   "qemu-ga"
  ],
  "offscreen-code": [
   "                         ",
   "\t\t\t\t\t\t\t\t",
   " \t \t",
   "\t \t "
  ],
  "bidi-control": [
   "\u202a",
   "\u202b",
   "\u202c",
   "\u202d",
   "\u202e",
   "\u2066",
   "\u2067",
   "\u2068",
   "\u2069"
  ],
  "cryptominer": [
   "stratum",
   "xmrig",
   "minerd",
   "cryptonight",
   "minexmr",
   "supportxmr",
   "nanopool",
   "2miners",
   "hashvault",
   "moneroocean",
   "nicehash"
  ],
  "destructive-command": [
   "rm ",
   "rm\t",
   "mkfs.",
   "if=/dev/",
   "vssadmin",
   "wbadmin",
   "bcdedit",
   "cipher",
   "format ",
   ":()"
  ],
  "charcode-string": [
   "fromcharcode",
   "chr(",
   "[char]",
   "\\u00"
  ],
  "hidden-url-encoded": [
   "ahr0c",
   "//:ptth",
   "//:sptth",
   "68747470"
  ],
  "split-url": [
   "\"h\"",
   "'h'",
   "\"ht\"",
   "'ht'",
   "\"htt\"",
   "'htt'",
   "hxxp"
  ],
  "python-obfuscator": [
   "pyarmor",
   "lambda",
   "exec"
  ],
  "shell-decode-exec": [
   "base64",
   "xxd",
   "openssl"
  ],
  "batch-obfuscation": [
   "^",
   "[char]",
   "comspec",
   "programdata",
   "public:"
  ],
  "custom-package-index": [
   "index-url",
   "registry"
  ],
  "go-generate-shell": [
   "go:generate"
  ],
  "cap-network": [
   "requests",
   "httpx",
   "aiohttp",
   "urllib",
   "http",
   "smtplib",
   "ftplib",
   "paramiko",
   "urlopen",
   "fetch",
   "axios",
   "sendbeacon",
   "net.",
   "socket",
   "curl",
   "wget",
   "invoke-",
   "webclient",
   "reqwest",
   "tcpstream",
   "urlsession",
   "undici",
   "file_get_contents"
  ],
  "cap-exec": [
   "subprocess",
   "os.system",
   "os.popen",
   "os.exec",
   "os.spawn",
   "child_process",
   "exec",
   "spawn",
   "runtime.getruntime",
   "processbuilder",
   "passthru",
   "proc_open",
   "process.start",
   "shellexecute",
   "createprocess",
   "winexec",
   "start-process",
   "command::new",
   "wscript.shell"
  ],
  "cap-eval": [
   "eval",
   "exec",
   "function",
   "vm.runin",
   "import_module",
   "__import__",
   "ctypes",
   "virtualalloc",
   "invoke-expression",
   "iex"
  ],
  "cap-decode": [
   "b64decode",
   "atob",
   "buffer.from",
   "frombase64string",
   "base64",
   "zlib.decompress",
   "fromhex",
   "unhexlify",
   "fromcharcode",
   "codecs.decode",
   "gzinflate"
  ],
  "cap-env": [
   "os.environ",
   "process.env",
   "getenv",
   "$env:",
   "std::env"
  ],
  "cap-homedir": [
   "expanduser",
   "homedir",
   "path.home",
   "userprofile",
   "appdata",
   "$home",
   "userhomedir"
  ]
 },
 "HOST_FLAGS": {
  "request-catcher": {
   "risk": "high",
   "why": "Throwaway endpoint for capturing whatever is sent to it",
   "suffixes": [
    "webhook.site",
    "requestbin.com",
    "requestbin.net",
    "pipedream.net",
    "requestcatcher.com",
    "interact.sh",
    "oast.fun",
    "oast.pro",
    "oast.live",
    "oast.site",
    "oast.online",
    "oast.me",
    "oastify.com",
    "burpcollaborator.net",
    "canarytokens.com",
    "beeceptor.com",
    "hookbin.com",
    "ptsv2.com",
    "postb.in",
    "dnslog.cn",
    "ceye.io"
   ]
  },
  "paste-site": {
   "risk": "medium",
   "why": "Paste site, often used to host second-stage scripts",
   "suffixes": [
    "pastebin.com",
    "paste.ee",
    "hastebin.com",
    "ghostbin.com",
    "rentry.co",
    "rentry.org",
    "controlc.com",
    "dpaste.com",
    "dpaste.org",
    "justpaste.it",
    "0bin.net",
    "pastes.io",
    "textbin.net",
    "ix.io",
    "sprunge.us",
    "termbin.com",
    "privatebin.net",
    "paste.rs"
   ]
  },
  "file-drop": {
   "risk": "medium",
   "why": "Anonymous file hosting, used to serve payloads and receive stolen files",
   "suffixes": [
    "transfer.sh",
    "file.io",
    "anonfiles.com",
    "0x0.st",
    "gofile.io",
    "catbox.moe",
    "bashupload.com",
    "temp.sh",
    "filebin.net",
    "mediafire.com",
    "mega.nz",
    "dl.dropboxusercontent.com",
    "cdn.discordapp.com",
    "media.discordapp.net",
    "pixeldrain.com",
    "sendspace.com",
    "workupload.com",
    "anonymfile.com",
    "store1.gofile.io"
   ]
  },
  "tunnel": {
   "risk": "medium",
   "why": "Tunnelling service that exposes someone's private machine",
   "suffixes": [
    "ngrok.io",
    "ngrok-free.app",
    "ngrok.app",
    "ngrok.dev",
    "trycloudflare.com",
    "serveo.net",
    "localhost.run",
    "loca.lt",
    "localtunnel.me",
    "portmap.io",
    "playit.gg",
    "pagekite.me",
    "tunnelto.dev",
    "bore.pub",
    "telebit.cloud",
    "lhr.life"
   ]
  },
  "dynamic-dns": {
   "risk": "medium",
   "why": "Dynamic DNS hostname, typical of home-hosted command servers",
   "suffixes": [
    "duckdns.org",
    "no-ip.com",
    "no-ip.org",
    "no-ip.biz",
    "ddns.net",
    "hopto.org",
    "zapto.org",
    "sytes.net",
    "dynu.com",
    "dynu.net",
    "afraid.org",
    "dyndns.org",
    "serveftp.com",
    "myftp.org",
    "servebeer.com",
    "redirectme.net",
    "servehttp.com"
   ]
  },
  "url-shortener": {
   "risk": "medium",
   "why": "URL shortener hides the real destination",
   "suffixes": [
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "cutt.ly",
    "rb.gy",
    "goo.gl",
    "shorturl.at",
    "ow.ly",
    "t.ly",
    "tiny.cc",
    "rebrand.ly",
    "v.gd"
   ]
  },
  "chat-webhook": {
   "risk": "medium",
   "why": "Chat platform API, a common channel for sending stolen data",
   "suffixes": [
    "api.telegram.org"
   ]
  },
  "ip-lookup": {
   "risk": "low",
   "why": "Looks up this machine's public IP / location",
   "suffixes": [
    "ipify.org",
    "ipinfo.io",
    "ifconfig.me",
    "ifconfig.co",
    "icanhazip.com",
    "ip-api.com",
    "checkip.amazonaws.com",
    "ipapi.co",
    "geolocation-db.com",
    "wtfismyip.com",
    "myip.com",
    "ident.me",
    "ipecho.net"
   ]
  },
  "raw-code-host": {
   "risk": "low",
   "why": "Serves raw files; code fetched from here can change after you review the repo",
   "suffixes": [
    "raw.githubusercontent.com",
    "gist.githubusercontent.com",
    "gist.github.com",
    "objects.githubusercontent.com",
    "gitlab.com",
    "bitbucket.org",
    "codeberg.org"
   ]
  },
  "free-hosting": {
   "risk": "low",
   "why": "Free app hosting that anyone can stand up in minutes",
   "suffixes": [
    "vercel.app",
    "netlify.app",
    "herokuapp.com",
    "onrender.com",
    "repl.co",
    "replit.dev",
    "glitch.me",
    "pages.dev",
    "workers.dev",
    "web.app",
    "firebaseapp.com",
    "000webhostapp.com",
    "railway.app",
    "fly.dev",
    "pythonanywhere.com",
    "deno.dev",
    "surge.sh",
    "supabase.co",
    "firebaseio.com"
   ]
  }
 },
 "EXTRA_FLAGS": {
  "raw-ip": {
   "risk": "medium",
   "why": "Hardcoded IP address instead of a domain name"
  },
  "onion": {
   "risk": "high",
   "why": "Tor hidden service"
  },
  "abused-tld": {
   "risk": "low",
   "why": "Top-level domain that is cheap or free and heavily abused"
  },
  "hidden-url": {
   "risk": "high",
   "why": "This address was disguised in the source (base64 / hex / reversed)"
  },
  "discord-webhook": {
   "risk": "high",
   "why": "Discord webhook, the most common drop point for stolen data"
  },
  "non-registry-package": {
   "risk": "medium",
   "why": "Lockfile pulls a package from somewhere other than the official registry"
  },
  "local": {
   "risk": "info",
   "why": "Local or private network address"
  },
  "common": {
   "risk": "info",
   "why": "Well-known service"
  },
  "unrecognized": {
   "risk": "low",
   "why": "Not on the list of well-known services"
  }
 },
 "ABUSED_TLDS": [
  ".tk",
  ".ml",
  ".ga",
  ".cf",
  ".gq",
  ".top",
  ".icu",
  ".click",
  ".zip",
  ".mov",
  ".cfd",
  ".sbs",
  ".cyou",
  ".buzz",
  ".monster",
  ".quest",
  ".rest"
 ],
 "COMMON_SUFFIXES": [
  "github.com",
  "githubusercontent.com",
  "github.io",
  "githubassets.com",
  "npmjs.com",
  "npmjs.org",
  "yarnpkg.com",
  "pypi.org",
  "pythonhosted.org",
  "python.org",
  "golang.org",
  "go.dev",
  "crates.io",
  "docs.rs",
  "rust-lang.org",
  "rubygems.org",
  "maven.org",
  "apache.org",
  "gradle.org",
  "nuget.org",
  "packagist.org",
  "nodejs.org",
  "w3.org",
  "schema.org",
  "json-schema.org",
  "schemastore.org",
  "example.com",
  "example.org",
  "example.net",
  "google.com",
  "googleapis.com",
  "gstatic.com",
  "googlesource.com",
  "youtube.com",
  "youtu.be",
  "microsoft.com",
  "visualstudio.com",
  "azure.com",
  "windows.net",
  "live.com",
  "apple.com",
  "amazon.com",
  "amazonaws.com",
  "aws.amazon.com",
  "cloudflare.com",
  "jsdelivr.net",
  "unpkg.com",
  "cdnjs.cloudflare.com",
  "mozilla.org",
  "wikipedia.org",
  "stackoverflow.com",
  "stackexchange.com",
  "opensource.org",
  "creativecommons.org",
  "gnu.org",
  "spdx.org",
  "shields.io",
  "badge.fury.io",
  "travis-ci.org",
  "travis-ci.com",
  "circleci.com",
  "codecov.io",
  "coveralls.io",
  "readthedocs.io",
  "readthedocs.org",
  "docker.com",
  "docker.io",
  "ghcr.io",
  "quay.io",
  "kubernetes.io",
  "k8s.io",
  "debian.org",
  "ubuntu.com",
  "archlinux.org",
  "fedoraproject.org",
  "redhat.com",
  "kernel.org",
  "sourceforge.net",
  "twitter.com",
  "x.com",
  "linkedin.com",
  "facebook.com",
  "reddit.com",
  "medium.com",
  "discord.gg",
  "slack.com",
  "openai.com",
  "anthropic.com",
  "openrouter.ai",
  "huggingface.co",
  "pytorch.org",
  "tensorflow.org",
  "reactjs.org",
  "react.dev",
  "vuejs.org",
  "angular.io",
  "nextjs.org",
  "vercel.com",
  "netlify.com",
  "heroku.com",
  "typescriptlang.org",
  "eslint.org",
  "prettier.io",
  "babeljs.io",
  "webpack.js.org",
  "vitejs.dev",
  "tailwindcss.com",
  "getbootstrap.com",
  "jquery.com",
  "fontawesome.com",
  "sentry.io",
  "stripe.com",
  "paypal.com",
  "letsencrypt.org",
  "ietf.org",
  "iana.org",
  "unicode.org",
  "oracle.com",
  "java.com",
  "jetbrains.com",
  "kotlinlang.org",
  "swift.org",
  "android.com",
  "flutter.dev",
  "dart.dev",
  "pub.dev",
  "php.net",
  "ruby-lang.org",
  "djangoproject.com",
  "palletsprojects.com",
  "fastapi.tiangolo.com",
  "pydantic.dev",
  "sqlalchemy.org",
  "postgresql.org",
  "mysql.com",
  "mongodb.com",
  "redis.io",
  "sqlite.org",
  "nginx.org",
  "nginx.com",
  "contributor-covenant.org",
  "keepachangelog.com",
  "semver.org",
  "editorconfig.org",
  "git-scm.com",
  "gitlab.io",
  "bitbucket.io",
  "npm.im",
  "localhost"
 ],
 "REGISTRY_SUFFIXES": [
  "registry.npmjs.org",
  "registry.yarnpkg.com",
  "pypi.org",
  "files.pythonhosted.org",
  "crates.io",
  "static.crates.io",
  "rubygems.org",
  "proxy.golang.org",
  "repo.maven.apache.org",
  "repo1.maven.org",
  "packagist.org",
  "nuget.org",
  "npm.pkg.github.com",
  "github.com",
  "codeload.github.com",
  "npmjs.com",
  "opencollective.com",
  "tidelift.com",
  "sum.golang.org",
  "pub.dev",
  "hex.pm",
  "repo.hex.pm",
  "api.github.com",
  "nixos.org",
  "jsr.io",
  "npm.jsr.io"
 ],
 "AUTORUN": [
  {
   "path": "(^|/)\\.vscode/tasks\\.json$",
   "body": "\\\"runOn\\\"\\s*:\\s*\\\"folderOpen\\\"",
   "bodyFlags": "",
   "severity": "high",
   "title": "VS Code task runs automatically when the folder is opened",
   "why": "Opening the repo in VS Code (and trusting the workspace) runs this task without you starting it."
  },
  {
   "path": "(^|/)\\.devcontainer/[^/]*\\.json$|(^|/)\\.?devcontainer\\.json$",
   "body": "\\\"(?:initializeCommand|onCreateCommand|postCreateCommand|postStartCommand|postAttachCommand)\\\"\\s*:",
   "bodyFlags": "",
   "severity": "low",
   "title": "Dev container runs commands automatically",
   "why": "These commands run when the dev container / Codespace starts. initializeCommand runs on your host machine."
  },
  {
   "path": "(^|/)(\\.mcp\\.json|\\.cursor/mcp\\.json|\\.claude/settings(\\.local)?\\.json|\\.vscode/mcp\\.json)$",
   "body": "\\\"(?:command|hooks)\\\"\\s*:",
   "bodyFlags": "",
   "severity": "medium",
   "title": "AI coding-agent config launches commands",
   "why": "Opening this repo with an AI coding agent can start these commands (MCP servers or hooks) on your machine."
  },
  {
   "path": "\\.pth$",
   "body": "^\\s*import\\s",
   "bodyFlags": "m",
   "severity": "high",
   "title": ".pth file executes code at Python startup",
   "why": "A line starting with 'import' in a .pth file runs every time Python starts, in any project."
  },
  {
   "path": "(^|/)(sitecustomize|usercustomize)\\.py$",
   "body": "\\S",
   "bodyFlags": "",
   "severity": "medium",
   "title": "sitecustomize / usercustomize runs on every Python start",
   "why": "Python imports this file automatically on startup."
  },
  {
   "path": "(^|/)build\\.rs$",
   "body": "Command::new|TcpStream|\\breqwest\\b|\\bureq\\b|\\bcurl\\b",
   "bodyFlags": "",
   "severity": "medium",
   "title": "Cargo build script runs commands or uses the network",
   "why": "build.rs executes on your machine during `cargo build`."
  },
  {
   "path": "(^|/)\\.gitattributes$",
   "body": "\\bfilter\\s*=\\s*(?!lfs\\b)\\w+",
   "bodyFlags": "",
   "severity": "low",
   "title": "Custom git filter",
   "why": "Git filters run a command on checkout if the matching driver is configured."
  }
 ],
 "NPM_AUTO_SCRIPTS": [
  "preinstall",
  "install",
  "postinstall",
  "prepare",
  "preuninstall",
  "postuninstall"
 ],
 "RE": {
  "URL_RE": {
   "source": "\\b(?:https?|wss?|ftp|sftp|tcp|udp)://[^\\s'\\\"<>()\\[\\]{}\\\\,;`|^]+",
   "flags": "gi"
  },
  "HOST_PORT_RE": {
   "source": "(?:\\b(?:connect|create_connection|createConnection|connect_ex|TcpClient|Socket)\\s*\\(\\s*\\(?\\s*[\\\"']([\\w.\\-]{4,80})[\\\"']\\s*,\\s*(\\d{2,5})|Dial(?:Timeout|Context)?\\s*\\([^\\n\\\"]{0,40}\\\"(?:tcp|udp)[46]?\\\"\\s*,\\s*\\\"([\\w.\\-]{4,80}):(\\d{2,5})\\\"|[\\\"'`]((?:\\d{1,3}\\.){3}\\d{1,3})(?::(\\d{2,5}))?[\\\"'`]|/dev/(?:tcp|udp)/([\\w.\\-]{4,80})/(\\d{2,5}))",
   "flags": "g"
  },
  "PACKAGE_URL_RE": {
   "source": "\\.(?:tgz|tar\\.gz|tar\\.bz2|zip|whl|gem|crate|jar|git)(?:[?#]|$)",
   "flags": "gi"
  },
  "B64_URL_RE": {
   "source": "aHR0c(?:HM6Ly|DovL)[A-Za-z0-9+/]{4,}={0,2}",
   "flags": "g"
  },
  "HEX_URL_RE": {
   "source": "68747470(?:73)?3a2f2f(?:[0-9a-f]{2}){3,}",
   "flags": "gi"
  },
  "REV_URL_RE": {
   "source": "[^\\s'\\\"<>`]{4,200}//:s?ptth",
   "flags": "g"
  },
  "NPM_BENIGN_RE": {
   "source": "^\\s*(?:npx\\s+|pnpm\\s+(?:exec\\s+|dlx\\s+)?|yarn\\s+(?:run\\s+)?|npm\\s+(?:run|exec)\\s+)?(?:husky|patch-package|node-gyp|prebuild-install|node-pre-gyp|ngcc|electron-builder|electron-rebuild|opencollective|is-ci|only-allow|tsc|prisma|nuxt|lefthook|simple-git-hooks|playwright|build|compile|lint|test|bob|tsup|rollup|vite|webpack|svelte-kit|expo|pod-install|lerna|turbo|nx|ts-patch|panda|msw|cypress|puppeteer|npm-run-all|run-s|run-p)\\b",
   "flags": "gi"
  },
  "NPM_DANGER_RE": {
   "source": "(?:\\bcurl\\b|\\bwget\\b|https?://|node\\s+(?:-e|--eval)\\b|python[23]?\\s+-c\\b|base64|\\beval\\b|powershell|\\|\\s*(?:ba)?sh\\b|\\bnc\\b|/dev/tcp|\\bbash\\s+-c\\b|>\\s*/dev/null\\s+2>&1\\s*&)",
   "flags": "gi"
  },
  "SCRIPT_PATH_RE": {
   "source": "(?:node|python[23]?|bash|sh|ts-node|tsx|deno\\s+run|bun(?:\\s+run)?)\\s+((?:\\./)?[\\w./\\-]+\\.(?:c?js|mjs|ts|py|sh))",
   "flags": "g"
  },
  "SETUP_HOOK_RE": {
   "source": "\\bcmdclass\\b|class\\s+\\w+\\s*\\(\\s*(?:\\w+\\.)*(?:install|develop|build_py|build_ext|egg_info|sdist|bdist_egg)\\s*\\)",
   "flags": "g"
  },
  "SETUP_ACTION_RE": {
   "source": "urlopen|\\brequests\\.|\\bsocket\\.|\\bsubprocess\\b|os\\.system|os\\.popen|(?<![.\\w])exec\\s*\\(|b64decode|\\burllib\\b|\\bhttpx\\b",
   "flags": "g"
  },
  "OBFUSCATOR_IDENT_RE": {
   "source": "\\b_0x[a-f0-9]{4,6}\\b",
   "flags": "g"
  }
 },
 "EXEC_MAGIC": [
  [
   "4d5a",
   "Windows executable (PE)"
  ],
  [
   "7f454c46",
   "Linux executable (ELF)"
  ],
  [
   "feedface",
   "macOS executable (Mach-O)"
  ],
  [
   "feedfacf",
   "macOS executable (Mach-O)"
  ],
  [
   "cefaedfe",
   "macOS executable (Mach-O)"
  ],
  [
   "cffaedfe",
   "macOS executable (Mach-O)"
  ],
  [
   "cafebabe",
   "Java class or macOS universal binary"
  ],
  [
   "0061736d",
   "WebAssembly module"
  ],
  [
   "d0cf11e0",
   "Windows installer / legacy Office document (OLE)"
  ],
  [
   "4d534346",
   "Windows cabinet archive"
  ],
  [
   "6465780a",
   "Android bytecode (DEX)"
  ]
 ],
 "ARCHIVE_MAGIC": [
  [
   "504b0304",
   "ZIP archive"
  ],
  [
   "52617221",
   "RAR archive"
  ],
  [
   "377abcaf271c",
   "7-Zip archive"
  ],
  [
   "1f8b",
   "gzip archive"
  ],
  [
   "425a68",
   "bzip2 archive"
  ],
  [
   "fd377a585a",
   "xz archive"
  ]
 ],
 "EXEC_EXTS": [
  ".a",
  ".app",
  ".bin",
  ".cab",
  ".class",
  ".com",
  ".cpl",
  ".dex",
  ".dll",
  ".drv",
  ".dylib",
  ".efi",
  ".elf",
  ".exe",
  ".ko",
  ".lib",
  ".msi",
  ".msp",
  ".node",
  ".o",
  ".obj",
  ".ocx",
  ".out",
  ".pdb",
  ".pyd",
  ".scr",
  ".so",
  ".sys",
  ".wasm"
 ],
 "RISKY_BINARY_EXTS": {
  ".lnk": "Windows shortcut (can run arbitrary commands)",
  ".scr": "Windows screensaver executable",
  ".pif": "Windows program information file (executable)",
  ".docm": "Word document with macros",
  ".xlsm": "Excel workbook with macros",
  ".pptm": "PowerPoint with macros",
  ".xll": "Excel add-in (native code)",
  ".chm": "Compiled HTML help (can run scripts)",
  ".iso": "Disk image",
  ".img": "Disk image",
  ".dmg": "macOS disk image",
  ".pkg": "macOS installer package",
  ".deb": "Debian package",
  ".rpm": "RPM package",
  ".appimage": "Linux AppImage executable",
  ".apk": "Android app package",
  ".ipa": "iOS app package",
  ".jar": "Java archive (executable)",
  ".war": "Java web archive",
  ".pyc": "Compiled Python bytecode",
  ".pyo": "Compiled Python bytecode",
  ".whl": "Python wheel",
  ".nupkg": "NuGet package",
  ".vsix": "VS Code extension package",
  ".crx": "Chrome extension package",
  ".xpi": "Firefox extension package"
 },
 "ZIP_CONTAINER_EXTS": [
  ".3mf",
  ".aar",
  ".apk",
  ".crx",
  ".docm",
  ".docx",
  ".egg",
  ".epub",
  ".fig",
  ".ipa",
  ".jar",
  ".kmz",
  ".nupkg",
  ".odp",
  ".ods",
  ".odt",
  ".pptm",
  ".pptx",
  ".sketch",
  ".usdz",
  ".vsix",
  ".war",
  ".whl",
  ".xd",
  ".xlsm",
  ".xlsx",
  ".xpi"
 ],
 "CODE_EXTS": {
  ".py": "Python",
  ".pyw": "Python",
  ".pyx": "Python",
  ".ipynb": "Jupyter notebook",
  ".js": "JavaScript",
  ".jsx": "JavaScript",
  ".mjs": "JavaScript",
  ".cjs": "JavaScript",
  ".ts": "TypeScript",
  ".tsx": "TypeScript",
  ".mts": "TypeScript",
  ".cts": "TypeScript",
  ".vue": "Vue",
  ".svelte": "Svelte",
  ".html": "HTML",
  ".htm": "HTML",
  ".java": "Java",
  ".kt": "Kotlin",
  ".kts": "Kotlin",
  ".scala": "Scala",
  ".groovy": "Groovy",
  ".gradle": "Gradle",
  ".go": "Go",
  ".rs": "Rust",
  ".rb": "Ruby",
  ".php": "PHP",
  ".c": "C",
  ".h": "C",
  ".cc": "C++",
  ".cpp": "C++",
  ".cxx": "C++",
  ".hpp": "C++",
  ".cs": "C#",
  ".vb": "Visual Basic",
  ".fs": "F#",
  ".swift": "Swift",
  ".m": "Objective-C",
  ".mm": "Objective-C",
  ".dart": "Dart",
  ".lua": "Lua",
  ".pl": "Perl",
  ".pm": "Perl",
  ".r": "R",
  ".jl": "Julia",
  ".ex": "Elixir",
  ".exs": "Elixir",
  ".erl": "Erlang",
  ".hs": "Haskell",
  ".nim": "Nim",
  ".zig": "Zig",
  ".sol": "Solidity",
  ".sql": "SQL",
  ".tf": "Terraform",
  ".asm": "Assembly",
  ".s": "Assembly"
 },
 "SCRIPT_EXTS": {
  ".sh": "Shell",
  ".bash": "Shell",
  ".zsh": "Shell",
  ".fish": "Shell",
  ".ksh": "Shell",
  ".command": "Shell",
  ".ps1": "PowerShell",
  ".psm1": "PowerShell",
  ".psd1": "PowerShell",
  ".bat": "Batch",
  ".cmd": "Batch",
  ".vbs": "VBScript",
  ".vbe": "VBScript",
  ".jse": "JScript",
  ".wsf": "Windows Script",
  ".hta": "HTA",
  ".reg": "Registry file",
  ".applescript": "AppleScript",
  ".ahk": "AutoHotkey",
  ".au3": "AutoIt",
  ".service": "systemd unit",
  ".desktop": "Desktop entry",
  ".pth": "Python .pth"
 },
 "MANIFEST_NAMES": [
  ".envrc",
  ".gitattributes",
  ".gitmodules",
  ".mcp.json",
  ".npmrc",
  ".yarnrc",
  ".yarnrc.yml",
  "binding.gyp",
  "build.gradle",
  "build.gradle.kts",
  "build.rs",
  "cargo.toml",
  "cmakelists.txt",
  "compose.yaml",
  "compose.yml",
  "composer.json",
  "conftest.py",
  "devcontainer.json",
  "docker-compose.yaml",
  "docker-compose.yml",
  "gemfile",
  "gnumakefile",
  "go.mod",
  "justfile",
  "launch.json",
  "makefile",
  "manifest.in",
  "noxfile.py",
  "package.json",
  "pip.conf",
  "pipfile",
  "pom.xml",
  "procfile",
  "pyproject.toml",
  "rakefile",
  "settings.gradle",
  "setup.cfg",
  "setup.py",
  "sitecustomize.py",
  "taskfile.yml",
  "tasks.json",
  "tox.ini",
  "usercustomize.py",
  "vagrantfile"
 ],
 "LOCKFILE_NAMES": [
  "bun.lock",
  "cargo.lock",
  "composer.lock",
  "flake.lock",
  "gemfile.lock",
  "go.sum",
  "mix.lock",
  "npm-shrinkwrap.json",
  "package-lock.json",
  "packages.lock.json",
  "pipfile.lock",
  "pnpm-lock.yaml",
  "poetry.lock",
  "pubspec.lock",
  "uv.lock",
  "yarn.lock"
 ],
 "CONFIG_EXTS": [
  ".bazel",
  ".bzl",
  ".cfg",
  ".cmake",
  ".conf",
  ".csproj",
  ".env",
  ".gemspec",
  ".ini",
  ".json",
  ".mk",
  ".nix",
  ".nuspec",
  ".plist",
  ".podspec",
  ".properties",
  ".props",
  ".sln",
  ".targets",
  ".toml",
  ".vcxproj",
  ".xml",
  ".yaml",
  ".yml"
 ],
 "DOC_EXTS": [
  ".adoc",
  ".md",
  ".mdx",
  ".org",
  ".rst",
  ".tex",
  ".txt"
 ],
 "DATA_EXTS": [
  ".css",
  ".csv",
  ".geojson",
  ".jsonl",
  ".less",
  ".lock",
  ".log",
  ".map",
  ".ndjson",
  ".po",
  ".pot",
  ".sass",
  ".scss",
  ".snap",
  ".sum",
  ".svg",
  ".tsv"
 ],
 "VENDORED_PARTS": [
  ".next",
  ".nuxt",
  ".venv",
  "__pycache__",
  "bower_components",
  "build",
  "dist",
  "node_modules",
  "out",
  "pods",
  "site-packages",
  "target",
  "third-party",
  "third_party",
  "vendor",
  "venv"
 ],
 "CI_RE": {
  "source": "(^|/)(\\.github/(workflows|actions)/|\\.circleci/|\\.gitlab-ci\\.yml$|\\.travis\\.yml$|azure-pipelines\\.ya?ml$|jenkinsfile$|\\.husky/|\\.githooks/|\\.buildkite/|bitbucket-pipelines\\.yml$|\\.drone\\.yml$|\\.devcontainer/|\\.vscode/|\\.claude/|\\.cursor/)",
  "flags": "i"
 }
};
