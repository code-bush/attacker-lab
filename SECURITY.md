# Security policy

attacker-lab is **deliberately vulnerable**. It is a teaching lab, meant to run only on
your own machine.

## What not to report

The planted flaws are the point of the lab. Each one is marked in the code with a
`VULNERABLE (<id>)` comment on the line before it, and listed under its ID in
[`security/exercises.toml`](security/exercises.toml). Please do not report those, or
anything that only works because of one of them.

## What to report

Please report these privately:

- a way out of the lab's isolation: from the lab to your network, the host, or Docker
  itself;
- a flaw in the tooling, CI or scripts (`scripts/`, `.github/`, the `Makefile`, the exploit
  harness);
- a fix tag `fix-<id>` that does not fix its exercise;
- a real secret in the repository. The lab's own passwords and the fake credentials,
  which contain `EXAMPLE` or start with `lab-`, are not secrets.

## How to report

Use GitHub's private vulnerability reporting: open the repository's **Security** tab and
choose **Report a vulnerability**. Please do not open a public issue for any of the above.

## Supported versions

Only the latest `main` and `fixed` branches and the current `fix-<id>` tags are supported.
