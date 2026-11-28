# ssh-config-audit

Offline static checker for a documented subset of OpenSSH client `ssh_config`. It checks Host pattern declarations, repeated aliases, selected directives and their values. It never starts SSH or reads private key contents.

## Requirements

Python 3.11 or newer. Standard library only.

## Usage

```powershell
python ssh_config_audit.py .ssh/config
python ssh_config_audit.py .ssh/config --json
```

Supported directives include `Host`, `Match`, `HostName`, `User`, `Port`, `IdentityFile`, `IdentitiesOnly`, `ForwardAgent`, `ProxyJump`, `ProxyCommand`, and common keepalive settings. Unknown directives are reported so the supported subset is explicit; this is not a complete OpenSSH parser. Exit codes: 0 valid, 1 findings, 2 unreadable file.

## Tests

```powershell
python -m unittest -v
```

## License

MIT. See [LICENSE](LICENSE).
