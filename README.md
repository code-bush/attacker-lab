# attacker-lab

> **Deliberately vulnerable training lab. Never expose to a network.**
>
> Every page of the lab carries that banner. The app in this repository is broken on
> purpose. Run it only on your own machine, with `make up`, and never deploy it anywhere.

## What it is for

attacker-lab is a small invoicing app, Brightledger, written for this lab with security
holes planted in it, one per exercise. You start it on your own machine, break in with a
browser, `curl` and the ready-made Python scripts in `exploits/`, and then read and run the
fix for each hole.

Brightledger has users, invoices, comments on invoices, a pay form for invoices, statements
that users can share with a bookkeeper, a password reset, and an admin page where the admin
installs invoice export plugins. A second container plays a cloud metadata service that
hands out fake credentials, the target of the SSRF exercise. Nothing in the lab is real: the accounts, invoices, email addresses and
credentials are all made up, and the credentials contain `EXAMPLE` or start with `lab-`.
No money moves when an invoice is paid: the lab only records it.

## Requirements

Tested on Linux only.

- Docker Engine 28.0.0 or newer, with Compose v2 (`docker compose`), and not 28.2.0 to
  28.3.2. The lab network's isolation from your machine depends on an Engine 28.0.0
  feature, and 28.2.0 to 28.3.2 have CVE-2025-54388 (below). `make up` checks the version
  and refuses to start on anything older or in that range; 28.3.3 or newer is fine.
- Git, to clone this repository.
- [uv](https://docs.astral.sh/uv/), to run the exploit scripts and the tests. It installs
  the right Python by itself.
- GNU Make and Python 3.10 or newer as `python3` (`make up` runs two small checks with it).

Docker Desktop on macOS and Windows will probably work and is untested.

## Start, stop, reset

Start the lab with `make up` only, never with `docker compose up` directly.

```console
make up       # http://127.0.0.1:8088/ (make up LAB_PORT=8089 to use another port)
make down     # stop it; the data stays
make reset    # throw away all lab state, then start again from the seed data
make logs     # follow the containers' logs
make steal-db # copy the lab's database to stolen/lab.db (for a04-password-hashing)
make mail     # print the lab mailbox, where password reset links land
make admin-password # print the admin's password, made at random on first start
make a09-log  # replay three attacks, save the app's log to build/a09/ (for a09-logging)
```

`make steal-db` plays "a copy of the database leaked". It reads the database file out of
the running app container and writes it to `stolen/` in your checkout, which git ignores.
It changes nothing in the lab. The copy holds the app's data only: the mailbox is a
separate file (below) and does not leak with it. `make reset` deletes `stolen/` along with the lab's data, so
take a new copy after every reset.

`make up` checks the engine version, creates the containers without starting them, and
verifies that the lab network has no address on your machine; it removes the lab if that
check fails. Plain `docker compose up` skips those checks, and on an older engine the lab
could reach services on your machine.

The first `make up` downloads the base images and the app's Python packages. After that
the lab needs no network. The app and the metadata service have no route out at all (see
below); the proxy, which runs no lab code, is the one container on a normal network.

## How the lab keeps you safe

- **Only your machine can reach it.** The lab is published on `127.0.0.1` only. Docker
  Engine 28.0.0 also blocks other hosts on your network from reaching ports published on a
  loopback address: its [release notes](https://docs.docker.com/engine/release-notes/28/#2800)
  list "Fix a security issue that was allowing neighbor hosts to connect to ports mapped
  on a loopback address" ([moby/moby#49325](https://github.com/moby/moby/pull/49325)).
  Engines 28.2.0 to 28.3.2 lose that protection after a firewalld reload
  ([CVE-2025-54388](https://github.com/moby/moby/security/advisories/GHSA-x4rx-4gw3-53p4),
  fixed in [28.3.3](https://docs.docker.com/engine/release-notes/28/#2833)), so `make up`
  refuses them.
- **The app cannot reach out.** The app and the metadata service sit only on an
  [internal](https://docs.docker.com/reference/cli/docker/network/create/#internal)
  Docker network, which has no route to the internet. Its gateway mode is `isolated`
  (added in Engine 28.0.0), so the network has no address on your machine either: "No
  address is assigned to the bridge when the network is created with gateway mode
  `isolated`" ([gateway modes](https://docs.docker.com/engine/network/port-publishing/#gateway-modes)).
  The proxy (Caddy, configured in `proxy/Caddyfile`) is the only container on both that
  network and a normal one. It runs no lab code, is published only on `127.0.0.1`, and
  forwards to the app and nothing else.
- **IPv6 stays off** on the lab's networks, because an IPv6-enabled network would give your
  machine an address the app could reach. If your Docker daemon forces IPv6 on for new
  networks, `make up` refuses to start and says the network has IPv6 enabled.
- **It answers only to its own name.** The app serves requests whose `Host` is
  `127.0.0.1:<port>` or `localhost:<port>` and answers anything else with an empty
  `421 Misdirected Request`, so a copy reached under another name (by DNS rebinding, say)
  serves nothing.
- **Hardened containers.** Every container runs as a non-root user with a read-only root
  filesystem, all capabilities dropped and `no-new-privileges`. Nothing from your machine
  is mounted; the database lives on a Docker volume that `make reset` deletes.

## Accounts

| Username | Password             | Role  |
|----------|----------------------|-------|
| `alice`  | `lab-sunshine`       | user  |
| `bob`    | `lab-dragon`         | user  |
| `admin`  | random, see below    | admin |

These passwords are published here and are good for nothing but this lab. The admin has
no published password: the first start (and every `make reset`) gives it a random one,
which `make admin-password` prints. To choose it yourself, set it before the first start
or a reset: `LAB_ADMIN_PASSWORD=... make reset`. The lab refuses to start if that is one of
the passwords above, `lab-admin-changeme` (the default it used to ship), or shorter than 8
characters. The exploit scripts read the same variable.

The lab sends no email. Messages the app would send, such as password reset links, land in
a mailbox that stands for the users' inboxes: a file of its own, `mailbox.db`, next to the
app's database on the lab's volume. `make mail` prints it, read-only, from the running
app container. `make reset` empties it along with everything else.

## Exercises

Each exercise has an ID, a planted flaw in `main`, an exploit script
`exploits/<id>.py`, and a fix. Links to the posts that walk through them are added here
as the posts are published.

| ID | OWASP Top 10 class | Post |
|----|--------------------|------|
| `a01-idor` | A01 Broken Access Control | *(not published yet)* |
| `a01-ssrf` | A01 Broken Access Control | *(not published yet)* |
| `a02-debug` | A02 Security Misconfiguration | *(not published yet)* |
| `a02-default-creds` | A02 Security Misconfiguration | *(not published yet)* |
| `a04-password-hashing` | A04 Cryptographic Failures | *(not published yet)* |
| `a05-sqli` | A05 Injection | *(not published yet)* |
| `a05-xss` | A05 Injection | *(not published yet)* |
| `a06-discount` | A06 Insecure Design | *(not published yet)* |
| `a08-plugin-signing` | A08 Software or Data Integrity Failures | *(not published yet)* |
| `a07-lockout` | A07 Authentication Failures | *(not published yet)* |
| `a07-reset-token` | A07 Authentication Failures | *(not published yet)* |
| `a07-session-fixation` | A07 Authentication Failures | *(not published yet)* |
| `a09-logging` | A09 Security Logging and Alerting Failures | *(not published yet)* |
| `a10-fail-open` | A10 Mishandling of Exceptional Conditions | *(not published yet)* |

A03 Software Supply Chain Failures has no planted flaw in the app and no exploit script.
Its material is `exercises/a03/`, the dependency list of a made-up project pinned to old
releases with known advisories. It is never installed or imported; `make a03-audit` audits
it and writes a CycloneDX SBOM of it (see [exercises/a03/README.md](exercises/a03/README.md)).

Invoice export plugins (`a08-plugin-signing`) must be signed once the fix is in. The lab
trusts one Ed25519 public key, `app/keys/plugin-signing.pub.pem`, built into the app
image, and runs a plugin only with a detached signature from it over the plugin's exact
bytes. `exercises/a08/invoice_summary.py` is a sample plugin, and `invoice_summary.py.sig`
is its signature: install both on the admin's plugin page. The repository holds **no
private key**. The sample was signed with a throwaway key made in memory for that one
signature and never saved, so nobody can sign another plugin for the lab's key. To sign
your own plugins, make your own key outside this checkout and build the lab with its
public half:

```console
openssl genpkey -algorithm ed25519 -out ~/lab-plugin-key.pem        # keep it out of the repo
openssl pkey -in ~/lab-plugin-key.pem -pubout -out app/keys/plugin-signing.pub.pem
openssl pkeyutl -sign -inkey ~/lab-plugin-key.pem -rawin -in my_plugin.py -out my_plugin.py.sig
make reset                                                          # rebuilds the image
```

`a09-logging` asks whether the app records attacks at all. Its exploit reads the app's log
rather than attacking it: `make a09-log` replays a failed sign-in, an ordinary user refused
the admin page and an admin opening it, then saves the app container's log to
`build/a09/app.log`; `uv run exploits/a09-logging.py` then looks for an event for each.

With the `a01-ssrf` fix, the invoice import fetches only `https://invoices.example.com/...`,
the one host on its allowlist (`IMPORT_ALLOWED_HOSTS` in `app/__init__.py`). The lab's app
has no route out, so even an allowed URL fails, with the same generic error as a refused
one. That is expected: the fix is shown by what it refuses, and by its unit tests in
`tests/test_url_import.py`.

Run an exploit against the running lab:

```console
uv run exploits/<id>.py
```

It prints one line and exits `0` if the attack worked, `1` if it did not (the hole is
fixed, or not planted yet), and `2` if the lab is not running (start it with `make up`).
Exit `3` means the exploit itself crashed, so nothing was decided.

## Comparing the vulnerable and fixed code

`main` is the vulnerable lab. Each fix is a tag, `fix-<id>`: one commit made on the version
of `main` it fixes. `main` may have moved on since, so compare a fix with its own parent,
not with today's `main`. The branch `fixed` is the current `main` with every fix applied.

```console
git fetch --tags
git diff fix-<id>^ fix-<id>     # what one fix changes, against the lab it was written for
git show fix-<id>               # the same, with the fix's commit message
git switch --detach fix-<id>    # the lab with only that fix
git switch fixed                # the lab with every fix
git switch main                 # back to the vulnerable lab
git diff main fixed             # every fix at once, against the current main
```

After switching, run `make reset` so the lab is rebuilt from the code you checked out,
then run the exploit again. On `fix-<id>`, that exercise's exploit exits `1` and the
others still exit `0`; on `fixed` every exploit exits `1`.

`make reset` also deletes `stolen/`, since that copy came from the database it throws away;
for `a04-password-hashing`, run `make steal-db` again before the exploit. On `fixed` and on
`fix-a02-default-creds` the admin has no published password: set `LAB_ADMIN_PASSWORD`
before `make reset` (see [Accounts](#accounts)) so the exploits that sign in as the admin
can use it.

## For contributors

Conventions, the local gate, fix tags and publishing are in [CONTRIBUTING.md](CONTRIBUTING.md).

## Licence

The lab is licensed under the [Apache License, Version 2.0](LICENSE). The planted flaws are
there to be studied; the licence gives no warranty, and the lab must never run anywhere but
your own machine.
