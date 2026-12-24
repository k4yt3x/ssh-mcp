# Tools

## Connecting

- **Credentials:** `private_key` or `private_key_file` (with `private_key_passphrase` if it is
  encrypted), optionally `certificate` or `certificate_file`, and `password` for password and
  keyboard-interactive login. Methods are tried as the server offers them, so two-step logins work.
- **Host key:** `host_key_fingerprint`, `known_hosts_file` or `accept_new_host_key`; see
  [security](security.md).
- **`via`:** the token of another connection to use as a jump host. Disconnecting the jump host
  closes the connections through it.
- **`allow_legacy_algorithms`:** also offers SHA-1 key exchange and MACs, CBC and 3DES ciphers, DSA
  keys and NIST-curve key exchange, and signs with an RSA key using SHA-1 for a server that lists no
  SHA-2 RSA signatures. `ssh-rsa` host keys are accepted without it, as a last choice.
- **`idle_timeout_seconds`:** closes a connection nobody has used for this long (default 3600, 0
  for never).

## Shells

- A program that answers the POSIX shell setup (sh, bash, zsh, dash, ash) is *managed*:
  `shell_run` reports exit codes, and results say when it is at its prompt.
- The setup is one line `shell_open` types into the shell. It turns off echo, line editing and
  history expansion, makes the prompts invisible markers, clears the hooks run around each command
  and prompt (bash's `PROMPT_COMMAND` and `DEBUG` trap, zsh's `precmd`, `preexec` and
  `zshaddhistory`), unsets `HISTFILE` so no history is saved, and sets the pagers to `cat`. Prompt
  themes, and tools hooked there such as atuin or direnv in bash, do not run.
- Anything else (fish, REPLs, device CLIs), or `raw: true`, is a plain terminal driven with
  `shell_send` and `shell_read`. With `raw: true`, nothing is typed into it.
- A command still running after `wait_seconds` keeps running; `shell_read` reports how it ended.
- A shell ends with its connection, which hangs up what runs in it, also what was started with
  `&`. A connection closes after `idle_timeout_seconds` without a tool call, even while a command
  runs in one of its shells.
- A command left incomplete (an unclosed quote or here-document) is canceled.
- A call the client cancels interrupts nothing; its output waits for `shell_read`.
- Full-screen programs are shown as the rendered screen, cut to `max_output_bytes`. Programs that
  ask the terminal about itself get an answer, except at the prompt.

### Output

- Each result returns only new output. While a command runs, the oldest comes first and the rest
  waits for `shell_read`; `from: latest` skips to the end.
- Once the shell is back at its prompt, output over `max_output_bytes` is cut in the middle.
  `shell_read` with `from: command` returns the last command's output again.
- Output nobody read before the last command or input is shown under its own heading, cut to the
  room that is left.
- `until` ignores the first appearance of the text typed in the same call, since that is usually
  the terminal's echo.

### Windows servers

- A server counts as Windows when its version string says so, as OpenSSH for Windows's does.
- `cmd.exe`, Windows PowerShell and PowerShell 7 are managed when they show their usual prompt
  (`C:\...>` or `PS C:\...>`). The setup replaces the prompt and sets `GIT_PAGER` to `cat`; in
  PowerShell it also unloads PSReadLine and turns progress bars off.
- `cmd.exe` runs a command line by line, as if typed: `for` takes `%i`, not `%%i`, and labels and
  `goto` do not work. `%ERRORLEVEL%` is 0 at the start of each `shell_run`.
- PowerShell's exit code is 0 when the last statement succeeded, a failed program's own code, and 1
  otherwise.
- Output is read off the server's console, which turns tabs into spaces and drops spaces at the end
  of lines.
- The server does not report the exit code of a program run in a terminal, such as a shell that
  ends with `exit 3`. For a command that `exec` stopped it reports 0, so the result gives no code.
- `exec` returns the bytes a program prints. Outside ASCII they are often in the server's code page
  and arrive damaged; a shell shows them right.

## Files

- Remote paths that are relative or start with `~/` start at the login directory. Local paths must
  be absolute or start with `~/`.
- `write_file` and `edit_file` write in place, keeping the owner, permissions and symlinks. On one
  connection they run one at a time, so edits sent together all apply.
- In a file whose lines end in `\r\n`, `edit_file` also matches `\n` in `old_string` against them,
  and writes `\n` in `new_string` as `\r\n`. In a file that mixes both endings, `new_string` is
  written as sent unless `old_string` matched that way.
- `upload` and `download` copy folders recursively, with permissions and symlinks. Each file is
  written under a temporary name and renamed into place. An existing destination needs `overwrite`,
  and its parent folder must exist. Folders that already exist keep their permissions.
- `read_file` returns PNG, JPEG, GIF and WebP files as images, whatever they are called. It does not
  write them to this machine.
- Sockets, devices and pipes are skipped inside folders and refused on their own, including by
  `write_file`.
- A canceled `upload`, `download`, `write_file` or `edit_file` stops before its next change.
- `upload` refuses a folder holding a name that is not UTF-8, before it writes anything.

## Limits

- `exec` sends TERM, then KILL, at its timeout; processes it started in the background may survive.
  It stops a command after 64 MiB of output. After the command exits, it returns once output has
  paused for 1 second, and at most 10 seconds later, even if a background process still holds its
  output open.
- A shell keeps the last 16 MiB of output. `shell_close` returns at most 64 KiB.
- A server that makes `HISTFILE` read-only, as audit setups do, keeps the whole history, the setup
  line and command wrappers included. zsh set to save each line as it is entered
  (`INC_APPEND_HISTORY`, `SHARE_HISTORY`) saves the setup line unless `HIST_IGNORE_SPACE` is also
  set, and busybox ash may save it too. ksh, which opens its history file at startup, may save
  every line.
- Some encrypted keys cannot be decrypted: old-style PEM keys other than RSA with AES-128-CBC, and
  PKCS#8 keys with PBES1 or PKCS#12 encryption. `ssh-keygen -p -f <key file>` rewrites them in
  OpenSSH format; for PBES1, `openssl pkcs8 -topk8 -v2 aes-256-cbc` re-encrypts them (OpenSSL 3
  also needs `-provider legacy -provider default`).
- `read_file` and `edit_file` take files up to 64 MiB; `read_file` returns 256 KiB at a time, and
  images up to 3 MiB.
- `download` refuses a folder with more than 100,000 entries.
- Servers cap channels per connection (OpenSSH's `MaxSessions`, 10 by default). Each shell,
  running command and SFTP session uses one; a folder download uses two. `connection_status` counts
  them.
- What the server sends through a forward is kept in memory until the local end reads it. When a
  connection's forwards hold over 128 MiB, those holding more than an even share are reset.
- `forward_close` stops new connections; those already open go on until they close.
- If the server's SFTP process dies, the file tools fail until the agent reconnects.
- The host key is checked on the first key exchange only, not when keys are renegotiated.
