# Licensing and pricing

> **Status: free.** The kit ships free, MIT, with no licence keys and no
> gated features. The hosted mode runs for anyone who starts it. This file
> is the record of the option that was priced and is not taken, plus the
> mechanism if you ever want it — the issuer and the verifier are still in
> the tree (`tools/make_licence.py`, `mcp_server/licence.py`), they just do
> not ship and they do not gate anything.

## The ladder

| tier | price | what it is | what it gets |
|---|---|---|---|
| **free** | $0 | the kit | the skill, the MCP server, all 74 analysers, the playbook, the doctor. MIT. Public repo. The hosted service is not included |
| **supporter** | **$5 / month** | a membership, not a download | everything free, plus the hosted triage service, the Discord role, the monthly drop (a new analyser or a playbook chapter), and the name in the credits |
| **team** | $29 / month, 5 seats | for a group | the above, plus the signed installer, the MCPB package, office hours, the private channel |
| **services** | $500–2,500 a job | the work | unpack a protected binary, recover a model, triage a sample you cannot run, train your team |
| **lifetime** | $249 once | for the people who hate subscriptions | the supporter tier, forever, and the Discord |

**$5 is the right number for the supporter tier and the wrong number for the
kit itself.** A $5 one-off download of the kit charges the 5% of your
audience that pays for things, and it takes the other 95% out of your
funnel — and the people in that 5% are the same people who would have
converted from a free download anyway. At $5/month you get the impulse
price *and* the recurring revenue, because the deliverable is continuous:
the hosted service, the Discord, the monthly drop.

**The arithmetic:**

| | |
|---|---|
| $5 minus Lemon Squeezy (5% + $0.50) or Gumroad (10%) | **$4.45–4.50** |
| a support ticket on a $5 tier | costs more than the tier pays |
| so the $5 tier must be | automated delivery + automated access, zero manual work |

That is the constraint: **$5 only works if nothing about it is manual.** No
manual key issuing, no manual support, no hand-holding. The keys are
issued by a script, the access is gated by the same script, and the hosted
usage is bounded so your cost per supporter stays under the price.

**One-off $5 is a different product** — a "supporter pack": the kit plus a
locked-down extra (the training notebooks, a private model, the signed
build). It converts worse than free but it converts to *paying* customers
at a higher rate. If you want one-off, make it $19–29 and give something
that has a floor: a year of updates, a month of the hosted service, a
session.

## The mechanism

Offline-verifiable, signed keys. No call home, no phone-home, no licence
server in the local path.

```
ST1.<base64url(payload)>.<base64url(ed25519 signature)>

payload = {"t": tier, "jti": id, "s": seats, "i": issued, "exp": expiry}
```

Issue one:

```powershell
python tools\make_licence.py --init
python tools\make_licence.py --issue supporter --months 1 --name "ACME Ltd"
python tools\make_licence.py --issue team --seats 5 --months 12
python tools\make_licence.py --ledger
```

The customer runs:

```powershell
$env:SUPERTOOL_LICENCE = "ST1.eyJleHAiOjE3..."
python mcp_server\server.py
```

**Put the key in the file, not only in the environment.** Measured: an MCP
host that spawns the server with the SDK's default filtered environment
drops `SUPERTOOL_LICENCE` — the variable never reaches the server and the
tier stays `free`. The environment variable works only when the host
passes the full environment through. Two file paths are always read:

```
~/.supertool/licence          the customer puts it here
<the supertool directory>/licence.txt
```

So the real instruction to a customer is: drop the key in
`~/.supertool/licence`. One line, no environment fiddling, works in every
host.

**The verifier** (`mcp_server/licence.py`) carries only the public key, so a
customer can check a key offline and cannot mint one. The private key stays
in `keys/` and never goes into a package — the packer excludes the whole
`keys/` directory, including the ledger with every key you ever issued.

Measured:

```
valid key  -> True  supporter  seats 1  expires 2026-12-16
tampered   -> False licence check failed: InvalidSignature()
no key     -> False free       no licence key set (SUPERTOOL_LICENCE)
```

## Where the switch is

| | free | supporter |
|---|---|---|
| the skill, the CLI, all 74 analysers | yes | yes |
| the MCP server, local | yes | yes |
| the MCP server, hosted (`--http`) | **no** — it exits with the issue command | yes |
| the hosted triage service | no | yes (bounded usage) |
| the Discord role, the monthly drop | no | yes |

The hosted mode refuses to start without a key:

```
$ python mcp_server\server.py --http 8737
ERROR hosted mode needs a supporter licence: no licence key set (SUPERTOOL_LICENCE)
ERROR issue one with: python tools/make_licence.py --issue supporter

$ SUPERTOOL_LICENCE=ST1... python mcp_server\server.py --http 8737
INFO  hosted mode as tier supporter, expires 2026-12-16
INFO  StreamableHTTP session manager started
```

**This is the part you can take back.** The local kit stays out there — you
cannot un-copy source code, and you should not try. The hosted service, the
licence keys, the Discord, the update channel and the registry entry are all
yours to close. That is the switch, and it sits on the part that costs you
money to run.

## What the free tier is for

Not charity and not a loss leader — it is the acquisition channel. The
person who unpacks their own binary because the kit made it easy is the
person who hires you for the one they cannot. The free tier exists to get
the kit into their hands; the $5 tier exists to keep it there; the services
are where the money is.

**Keep the anti-circumvention material out of every tier.** It is not in the
package, it is not in the skill, and it is not in the tier list above. It
is the one thing you cannot recall once it is downloaded, so it never goes
out.
