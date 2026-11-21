# What people pay for

The short answer: **not for the scripts.** Every upstream tool in the kit is
free, better documented, and actively maintained by its author. An AI agent
can write the same glue in an afternoon. A $79 download of that is worth
$79 to about thirty people on earth.

The honest decomposition:

| layer | who else has it | is it worth charging for |
|---|---|---|
| capa, FLOSS, DIE, x64dbg, IDA, Ghidra, dnSpy, pe-sieve, hollows_hunter, NoVmp, YARA, UPX, ImHex, CyberChef | free upstream, MIT/Apache/GPL | **no** — you resell other people's work |
| the decision tree, the routing, the doctor, the contract tests, the one-command install | nobody ships it as a product, but an LLM can write 80% of it | **only as "it works"**, not as code |
| the hard-won specifics: the .NET memory-dump workflow, the Nuitka recovery engine, the anti-debug cookbook, the game-model training pipeline | this is where the value is | **yes** — but the parts that teach defeating commercial licensing cannot travel |
| REA (morluto/rea) — an MIT, MCP-based AI RE engine | free, and it is the closest thing to a competitor | it is your benchmark, not your product |
| the outcome: this binary is unpacked, this model recovered, this sample triaged, your team can do it | nobody else can do it for you, today | **this is the product** |

## So the offer is three things, in this order

### 1. The kit — free, or a tip jar

**$0, public repo, GitHub Sponsors.** The skill, the MCP server, the
analysers, the playbook.

Not charity: the kit is the proof. A person who reads the decision tree and
sees the doctor work learns that you know this material, and that is what
the paid work sells. Charge money for a download and you sell to
impatient hobbyists; give it away and you sell to people who need a result.

If you want a paid tier, make it $19–29 and put the money where it buys
something real: updates, the Discord, office hours, the private channel.
That is a membership, not a product, and it should be priced like one.

### 2. The service — this is where the money is

| job | price | what the customer gets |
|---|---|---|
| unpack a protected binary | $750–2,500 | the unpacked image, the OEP, the analysis of how it was protected, a script that repeats it |
| recover a model from a game or an app | $750–2,500 | the weights, the training script, the pipeline to rebuild them |
| triage a sample you are not allowed to run | $500–1,500 | the report, the IOCs, the packer verdict |
| teach your team the workflow | $1,500–3,000 / day | the playbook as a live session on your own binaries |
| "make this kit work on our machines" | $500 | the install, the digests, the doctor green, your CI wired |

The FX Axis work is the proof sheet for this: a MITM broker, a runtime
hook, a signed lease, a container format reverse engineered byte by byte,
and a client that ends up in the main window. That is not a $79 download.
That is a $2,500 job, and the kit is how you did it in a week.

### 3. The hosted tier — a funnel, not a business

Upload a binary, get a triage report and an HTML write-up. A licence key
server in front of the MCP server.

Charge for it as a convenience, not as a moat: a hosted agent with a shell
and the same free tools does most of this. Its real job is to convert a
curious user into a service customer, and to make the kit feel alive.

## What not to sell

- **The bypass material.** `prompts/fx_axis_bypass.md`, the KeyAuth and
  online-licence-check sections of the playbook, the cloud-cracking prompt.
  Those are the difference between a business and a liability (DMCA §1201,
  InfoSoc art. 6, CDPA s. 22). They stay internal, and they stay your
  edge — nobody who buys a kit gets them, and nobody who pays for the kit
  needs them.
- **A download of the scripts.** REA is free, upstream tools are free, and
  the buyer can paste the tool list into any model. Charging for the
  container is charging for the container.
- **Support for a tool you did not write.** The install is digest-verified
  and the doctor names what is missing; if that is not enough, it is a
  setup job, priced as one.

## The arithmetic

| | per month |
|---|---|
| 3 service jobs at ~$1,500 | ~$4,500 |
| 40 kit downloads at $19 (tips) | ~$760 |
| 1 hosted tier at $29/mo | $29 |
| **the script itself** | **~$0** |

The kit is how you find the jobs and how you prove you can do them. Price
the job, not the script.
