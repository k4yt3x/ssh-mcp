# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/2.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.0] - 2026-12-24

### Added

- `shell_run` works in `cmd.exe` and PowerShell on Windows servers.
- `read_file` returns PNG, JPEG, GIF and WebP files as images.
- `shell_read` can skip to the latest output, or reread the last command's, with `from`.
- `connection_status` counts the channels in use, which servers limit.

### Changed

- A finished command's result shows the start and end of its output, apart from older output.
- Shell results say why a wait ended and what `until` matched, which is never the typed text's echo.

### Fixed

- Windows shells keep line breaks, show typed text once, and take a newline as enter.
- A command stopped at its timeout on a Windows server no longer reports exit code 0.
- A forwarded connection nobody reads no longer stalls everything else on the SSH connection.
- Results say when the connection ended under a call, or when the server allows no more channels.
- Programs that query the terminal at startup, such as nvim, get an answer.
- REPLs that redraw their input line, such as Python 3.13's, show it once.

## [0.1.1] - 2026-11-08

### Changed

- Managed shells save no history and skip prompt and command hooks, such as atuin's.
- Merging a folder with `overwrite` keeps the permissions of folders that already exist.
- `allow_legacy_algorithms` also lets RSA keys log in to servers that only take SHA-1.

### Fixed

- Commands containing `!` work in managed bash and zsh shells.
- Managed mode works on servers that make `HISTFILE` read-only.
- RSA certificate logins work against OpenSSH 8.8 and later.
- `upload` and `write_file` refuse pipes and devices instead of hanging.
- Edits sent together on one connection no longer overwrite each other.
- `edit_file` keeps `\r\n` line endings in files that use them.
- PKCS#8 keys made by `ssh-keygen` on macOS and Windows, and ones encrypted with 3DES, can be read.
- A canceled transfer, file edit or forward makes no further changes.
- A server without SFTP is reported at once instead of after two minutes.
- `exec` keeps output that arrives after the exit status and no longer misreports timeouts.
- Errors for missing folders, encrypted keys and SFTP failures say how to fix them.
- A key encrypted in a way that cannot be decrypted says so instead of blaming the passphrase.

### Security

- A host key no longer passes as new when a known_hosts line uses tabs or is damaged.
- A private key passed by mistake as `private_key_file` is no longer quoted back in errors.

## [0.1.0] - 2026-11-08

### Added

- An MCP server over stdio for SSH; each connection is reached only through its token.
- Login by private key (text or file, optionally encrypted), OpenSSH certificate, or password.
- Host key checks by fingerprint or known_hosts file, and `accept_new_host_key` for unknown hosts.
- Jump hosts through `via`, and `allow_legacy_algorithms` for old servers.
- `exec` for one-off commands with separate stdout and stderr, stdin, and a timeout.
- Persistent shells that report exit codes, keep long commands running and render full screens.
- A shell call the client cancels interrupts nothing; its output and outcome wait for `shell_read`.
- SFTP tools to read, write, edit, upload and download files; `--disable-sftp` removes them.
- Local, remote and dynamic (SOCKS5) port forwarding, each enabled by its own flag.

[Unreleased]: https://github.com/k4yt3x/ssh-mcp/compare/0.2.0...HEAD
[0.2.0]: https://github.com/k4yt3x/ssh-mcp/compare/0.1.1...0.2.0
[0.1.1]: https://github.com/k4yt3x/ssh-mcp/compare/0.1.0...0.1.1
[0.1.0]: https://github.com/k4yt3x/ssh-mcp/releases/tag/0.1.0
