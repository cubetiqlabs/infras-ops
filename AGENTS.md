# AGENTS.md

Server operation scripts, run on servers through `curl | sudo bash`.

## Layout

- `scripts/` one script per task
- `README.md` usage per script

## Script rules

- One self-contained bash file: no sourcing of other files.
- `curl`-safe: all code in functions, `main "$@" </dev/null` last, no prompts.
- Idempotent: a second run changes nothing.
- Never lock the admin out: validate input first, back up, verify, restore on failure.
- Support apt, dnf/yum and zypper distros; warn and skip what is unsupported.
- Public repo: no secrets, hostnames or IPs.

## Checks

```bash
bash -n scripts/*.sh
docker run --rm -v "$PWD:/mnt" koalaman/shellcheck:stable scripts/*.sh
```

Test behavior in containers (Ubuntu, Debian, Rocky 8 and 9). Firewall, systemd and SELinux need a real VM.

## Docs

Keep them short. Update `README.md` when flags or behavior change.
