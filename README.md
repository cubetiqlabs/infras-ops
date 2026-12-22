# infras-ops

Server operation scripts.

## secure-ssh

Public-key-only SSH with post-quantum key exchange, plus firewall, fail2ban, automatic security updates and kernel network settings. For Ubuntu, Debian, Rocky, Alma, RHEL, Fedora and openSUSE.

```bash
curl -fsSL https://raw.githubusercontent.com/cubetiqlabs/infras-ops/main/scripts/secure-ssh.sh \
  | sudo bash -s -- --user deploy --github <github-username>
```

**Keep your session open** until `ssh deploy@<server>` works in a new terminal.

| Flag | Meaning |
|------|---------|
| `--user NAME` | Sudo user to create or reuse (required) |
| `--github USER`, `--key KEY`, `--key-file PATH` | Public key source (one is required) |
| `--port N` | Change the SSH port |
| `--allow 80,443,51820/udp` | Extra ports to open in the firewall |
| `--skip-firewall`, `--skip-fail2ban`, `--skip-updates`, `--skip-sysctl` | Skip an extra |
| `--dry-run` | Show the SSH settings, change nothing |
| `--rollback` | Restore the SSH config from before the first run |

Undo:

```bash
curl -fsSL https://raw.githubusercontent.com/cubetiqlabs/infras-ops/main/scripts/secure-ssh.sh \
  | sudo bash -s -- --rollback
```

Know before you run:

- Root and password logins stop working. Users without an SSH key lose SSH access.
- The `--user` account gets passwordless sudo.
- The firewall is not enabled if it would block a listening port; list those in `--allow`.
- Docker-published ports bypass `ufw`.
- With `--port`, also open the port in your cloud provider's firewall.
- Post-quantum key exchange needs OpenSSH 8.5+ on both ends; older clients fall back to `curve25519`. Some clients (Rocky 9) do not offer it by default: check with `ssh -v <server> 2>&1 | grep 'kex: algorithm'`.
