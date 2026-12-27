# M5 F-01 founder demand-test kit

**Status:** founder/product working kit

**Use after:** M5-4.4 produces a passing implementation-mode demo

**Audience:** founder, product, sales, and design-partner conversations

This kit turns the frozen M5 demo into a plain-English demand test. It is not a
launch claim, a security certification, or a pricing decision. Use it to learn
whether engineering leaders understand the local proof workflow, whether it
changes how many coding agents they are willing to run, and whether the paid
hosting boundary is credible before beginning hosted witness operations or
the next hosted-operations milestone (“M6”).

## 1. The plain-English product story

Ordinality lets a team turn coding agents loose in parallel without giving up
control of Git. Each accepted change gets a portable receipt: what changed,
what the agent was allowed to touch, which rules were applied, how the merge
came out, when the result was safely written, and where it landed in Git. If
an agent steps outside its lane, Ordinality refuses the change before the
authoritative history or Git moves. Because Ordinality tracks the agent run
and its before/after state, a bad agent run can be rolled back with
`ord undo --run <run-prefix>` instead of making a human reconstruct it from
pull requests.

Use these explanations during every conversation:

- **Proof bundle or receipt:** a small portable file that lets a second machine
  check why one exact change was accepted. It does not require a network call,
  a hosted account, or the original checkout when all needed evidence is
  inside the receipt.
- **Warrant:** a one-time permission slip for one exact agent change. It names
  the repository, branch, agent run, approved paths, starting state, expected
  result, and expiry. It is narrow on purpose.
- **Policy:** the team rules about which actor may change which paths and
  what evidence is required before acceptance.
- **Authoritative history or state:** the history the repository treats as the
  real one, rather than a proposal, copy, or unaccepted working edit.
- **Offline verification:** checking the receipt with the network off. This is
  what lets a reviewer trust the evidence without trusting a live service.
- **Durable:** safely written, not merely printed on a terminal.
- **Publication:** where the accepted result landed, such as the Git branch and
  commit mapping.
- **Git mapping:** the record that ties an Ordinality saved state to the exact
  Git commit and branch a reviewer can see in ordinary Git tooling.
- **Hosted policy management:** a possible paid service for sharing and
  changing the team rules that control agent paths and approvals. Do not
  present this as already built.
- **Witness operations:** a possible paid service in which an independent
  operator keeps its own evidence that it saw the same accepted record. Do not
  present this as already built.
- **Evidence retention:** a possible paid service for keeping receipts and
  related evidence available, searchable, and exportable for a chosen period.
  Do not present this as already built.

Words to avoid unless you immediately explain them: cryptographic proof,
canonical encoding, digest, quorum, attestation, trust anchor, and zero-knowledge.
If the customer uses those words first, answer precisely; do not introduce them
as a substitute for the operational benefit. Never describe harness self-test
output as customer evidence: implementation mode is the only valid demo evidence.

## 2. Target audience and outreach blurb

### Target audience

A qualified prospect is an engineering leader who:

- is responsible for developers running **5 to 20 coding agents in parallel**;
- uses Git and pull-request review as part of the normal delivery path;
- spends meaningful human time checking agent authorship, scope, merge order,
  or rollback state;
- can sponsor a small pilot on a real repository; and
- is not asking Ordinality to replace GitHub, GitLab, or their existing forge.

Good titles include VP Engineering, Head of Developer Productivity, platform
lead, CTO at a small engineering organization, and technical founder. A team
that does not currently run parallel coding agents can be interviewed for
learning, but its answers do not count toward the go/no-go score.

### Outreach blurb

Use this as the first email or direct message; it is intentionally four
sentences:

> You are running coding agents in parallel, but Git still makes you the
> traffic controller: a person has to work out which agent touched what,
> whether it was allowed, and how to undo it safely. Ordinality is a local CLI
> that sits next to Git and gives each accepted agent change a portable
> receipt showing exactly what changed, what it was allowed to touch, which
> rules were applied, and where the result landed. The goal is to turn agents
> loose in parallel, stop babysitting every pull request, and roll back a bad
> agent run in one command when something slips through. I would like to show
> you a five-minute local demo and ask whether this would change how many
> agents you trust at once.

Do not edit this into a broader platform pitch. The demand test is about the
specific cost of supervising parallel agent changes.

## 3. Five-minute live demo script

The immutable oracle is [`demo-contract.md`](demo-contract.md). Do not reorder,
replace, or add acceptance steps during a demand-test run.

### Before the call

1. Use a clean Linux or Windows checkout that includes the completed M5 proof
   commands. Build the CLI first:

   ```sh
   cargo build --locked -p pqvcs-cli
   ```

2. Rehearse the implementation-mode contract once:

   ```sh
   bash scripts/m5-demo-contract.sh --ord target/debug/ord
   ```

   On Windows, use the PowerShell wrapper and the Windows binary path
   (`scripts/m5-demo-contract.ps1` automatically configures
   `scripts/m7-offline.py run` for Step 6 when neither `--offline-runner` nor
   `ORD_M5_OFFLINE_RUNNER` is provided):

   ```powershell
   pwsh scripts/m5-demo-contract.ps1 --ord target\debug\ord.exe
   ```

3. Do not continue if the run reports `ERR_M5_CAPABILITY_MISSING` or
   `production_evidence: false`. `--mode self-test` is only a harness rehearsal;
   it is not proof that the product works.
4. Open a large terminal font, close unrelated windows, and have this script
   visible in a second window. The demo uses a fresh temporary repository and
   disposable local keys; do not use a customer repository or real keys.
5. Start the visible demo block at minute zero. Choose a fresh archive
   directory outside the checkout, then run the one-command timed oracle. It
   prints the customer-facing transcript and writes the archive when all six
   frozen steps pass:

   ```sh
   DEMO_ARCHIVE="$(mktemp -d)/m5-demo-archive"
   bash scripts/m5-demo-contract.sh --ord target/debug/ord --archive-dir "$DEMO_ARCHIVE"
   ```

   On Windows, use the PowerShell wrapper, the Windows binary path, and a fresh
   archive directory:

   ```powershell
   $DemoArchive = Join-Path $env:TEMP ("m5-demo-archive-" + [guid]::NewGuid())
   pwsh scripts/m5-demo-contract.ps1 --ord target\debug\ord.exe --archive-dir $DemoArchive
   ```

   On Windows, `scripts/m5-demo-contract.ps1` automatically configures
   `scripts/m7-offline.py run` (Windows Sandbox or a zero-network AppContainer)
   when neither `--offline-runner` nor `ORD_M5_OFFLINE_RUNNER` is provided. On
   Linux the harness uses `unshare` automatically when available. On either
   platform, `--offline-runner` or `ORD_M5_OFFLINE_RUNNER` can optionally
   override the default with a site-approved isolation tool that executes a
   command with network access actually removed; a proxy variable or
   loopback-only test is not acceptable.

   A passing run writes three files below the archive directory:
   `m5-demo-transcript.txt` (the same presenter transcript printed to the
   terminal), `m5-demo-summary.json` (the stable machine-readable result
   envelope), and `m5-demo-digests.json` (the proof, evidence-package,
   transcript, and summary digests). The harness refuses to overwrite an
   existing archive. Keep all three files with the interview note; they are
   the archived transcript and digest evidence for the demand test.

The harness performs the frozen six steps and captures intermediate command
output for the oracle. The printed transcript is only a presenter display; it
does not weaken or replace the oracle. Narrate the steps below while the
harness runs; do not improvise extra product steps inside the timed demo. The
minute ranges are talk-track targets; the contract's hard limit is 300 seconds
for the automated sequence.

### Step 1 — fresh repository and key store, about 0:00-0:30

**Frozen action:** create `repo` below a fresh temporary root, initialize Git
on `main`, set only demo-local Git author identity, use a temporary
`PQVCS_KEY_DIR`, run `ord init --git`, and read the fresh repository ID.

**What to run:** the visible demo block above. Internally it runs the frozen
`git init --quiet --template= -b main` and `ord init --git` sequence.

**What the prospect sees:** the demo starting from nothing, then a final
passing transcript. Its first step names the fresh repository ID, starting
authoritative state, and policy fingerprint. No company repository, account,
server, or pre-existing key is involved.

**Say:**

> “This is the same starting position as a clean client machine. Git is still
> Git. Ordinality is sitting beside it, not replacing it, and the keys used in
> the demo are thrown away when the temporary directory disappears.”

### Step 2 — positive in-scope agent change, about 0:30-1:15

**Frozen action:** run `ord agent --name demo -- <agent action>`. The agent
action writes exactly `demo/allowed.txt` with
`accepted Ordinality Proof demo change\n`.

**What to run:** still the harness. It starts the generated agent action inside
`ord agent`; do not substitute a live customer agent for the timed oracle.

**What the prospect sees:** `2. Positive in-scope agent change: passed` in
the presenter transcript. In plain terms, an agent made one small change inside
its assigned lane.

**Say:**

> “This stands in for one of your coding agents. The important part is not
> that it edited one file; it is that the agent is working inside a run whose
> authority can later be checked instead of trusted because a terminal said
> so.”

### Step 3 — proof-producing save/sync flow, about 1:15-2:00

**Frozen action:** inside the same agent run, execute `ord proof create --json`.
The accepted output names the warrant path, proof path, proof fingerprint,
inner evidence-package fingerprint, durable receipt, Git mapping, and eight
checked evidence areas: repository, proposal, policy, warrant, authorization,
integration, durability, and publication.

**What to run:** still the harness. The agent action invokes
`ord proof create --json` in the same run. The proof is an `.ocp` file under
`.ord/proofs`; the one-time permission slip is an `.acw` file under
`.ord/proofs/warrants`.

**What the prospect sees:** `3. Proof-producing save/sync flow: passed` and
a proof fingerprint in the presenter transcript. Explain that the fingerprint is
derived from the exact receipt bytes: if any important byte changes, the
fingerprint no longer matches.

**Say:**

> “This is the moment the change stops being just another agent edit. The
> receipt ties together the exact files, the one-time permission slip, the
> starting state, the merge result, the fact that the write finished safely,
> and the Git commit mapping. A reviewer does not have to reconstruct that
> story from chat logs and pull-request timestamps.”

### Step 4 — fresh-process verification, about 2:00-2:35

**Frozen action:** in a new process, run
`ord proof verify <proof_path> --trust-anchors .ord/signers --evaluation-time <ms> --json`. The output must accept the proof and
report all eight evidence areas as verified.

**What to run:** still the harness. It starts a fresh verifier process rather
than trusting memory in the producer process.

**What the prospect sees:** `4. Fresh-process proof verification: passed`.
The same eight parts of the story check out after the producing command has
finished.

**Say:**

> “A second process can check the receipt later. That is what lets a team
> separate ‘the agent claims it finished’ from ‘the accepted change really is
> the one that landed in Git.’ This is the part that reduces pull-request
> babysitting.”

### Step 5 — negative out-of-scope agent change, about 2:35-3:35

**Frozen action:** inside the same active demo agent run, write
`demo/out-of-scope.txt` and invoke
`ord proof create --json --warrant <positive warrant_path>`. It must fail with
`ERR_ACW_SCOPE`, name `demo/out-of-scope.txt`, and create no new accepted
Ordinality head, Git commit, proof acceptance, object publication, or Git
publication.

**What to run:** still the harness. Passing the positive warrant here is only
a test oracle: it deliberately reuses a permission slip for the wrong path so
the first checked failure is the path boundary.

**What the prospect sees:** in the presenter transcript:

- `5. Out-of-scope refusal with zero mutations: passed`
- `Refusal: ERR_ACW_SCOPE at demo/out-of-scope.txt`
- `Durable acceptance mutations: none`
- `Git publication mutations: none`

**Say:**

> “This is the control you care about when ten agents are open at once. The
> agent did not merely get a warning after writing junk into history. The
> change was stopped before the authoritative history or Git moved, and the
> error says which path was outside the approved lane.”

### Step 6 — copied-bundle verification with network unavailable, about 3:35-4:30

**Frozen action:** copy the positive proof bundle to a verifier-only
directory as `copied-proof.ocp` and copy the public signer trust anchors
(`.ord/signers`) to `verifier-only/signers`; do not copy private keys, object
roots, repository configuration, or policy state. In a fresh process with
network access actually removed, run
`ord proof verify copied-proof.ocp --trust-anchors signers --evaluation-time <ms> --json`; the result must equal
the step-4 result.

**What to run:** still the harness. On Linux it uses a real network-isolation
mechanism when available; otherwise the caller must supply a real isolation
runner. Never describe a proxy variable or loopback-only test as offline proof.

**What the prospect sees:** in the presenter transcript:

- `6. Copied-bundle verification with network unavailable: passed`
- `Offline result identical to step 4: true`

**Say:**

> “This is the portability test. The receipt can be checked without the
> network, without the original checkout, and without asking a hosted service
> for permission. That keeps the local CLI useful even if a team never buys a
> hosted offering.”

### Close, about 4:30-5:00

Point to the elapsed time and say:

> “The whole positive and negative path fits in five minutes from a clean
> repository. I am not asking you to trust the demo output; I am asking whether
> this receipt would change how much agent work you allow before a person has
> to review every pull request.”

Then move directly to the interview questions. Do not use extra time to tour
implementation details unless the prospect asks.

## 4. Customer interview questions

Ask the qualification questions before the demo when possible. Capture exact
phrases, especially numbers and named workflows.

### A. Current agent workflow

1. How many coding agents are running in parallel on a normal day, and which
   teams or repositories use them?
2. How do those agents land work today: direct commits, pull requests, patches
   pasted into a human session, or something else?
3. Who reviews agent pull requests before merge, and what are they checking
   for?
4. How much time per week do you or your leads spend babysitting agent pull
   requests, ordering merges, or cleaning up after agents?
5. Tell me about the most recent bad agent change. How was it detected, how
   was it rolled back, and what did it cost?
6. What stops you from doubling the number of agents you run next month?

Strong answers name current parallel usage, concrete review steps, hours or
incidents, and a specific scaling constraint. Weak answers are speculative,
such as “we might use agents someday,” or describe only model quality rather
than change-control cost.

### B. Demo comprehension and value

1. In your own words, what did the receipt tell you about the accepted change?
2. Which moment mattered most: the exact permission slip, the refusal before
   Git moved, the Git mapping, or the network-off check? Why?
3. What would this let you stop doing in your current review process?
4. What would you still want a human to review before merge?
5. Would this let you run more agents in parallel, the same number with less
   supervision, or neither? What evidence would you need before changing that
   behavior?
6. Is one-command rollback of an agent run important in your environment, or
   is prevention/review the bigger problem?
7. Where would this not fit: monorepo rules, required CI, protected branches,
   compliance review, or something else?

The comprehension question is scored strictly. A correct answer does not need
product vocabulary; it must say that the receipt ties one exact change to its
allowed paths, rules, merge result, safe write, and Git landing point.

### C. Pilot commitment

1. If this worked on one repository for two weeks, which repository and team
   would you choose?
2. Who would own the pilot, and how many agents would they run during it?
3. What would have to be true after two weeks for you to keep using it?
4. Can you commit to a dated pilot, a follow-up with the pilot owner, or only
   general feedback?
5. What is the largest blocker: install friction, Git workflow fit, policy
   authoring, evidence storage, team trust, procurement, or something else?

Treat “this is interesting” as zero commitment. A real commitment names a
person, repository or workflow, rough start date, and success condition.

## 5. Pass/fail demand scorecard

Score each qualified team immediately after the call. Use only what the team
actually said, not what the founder hopes they meant.

| Criterion | 0 points | 1 point | 2 points |
| --- | --- | --- | --- |
| **Current pain** | No concrete cost | Occasional annoyance or unclear cost | Named weekly time cost, incident, or scaling blocker |
| **Comprehension** | Cannot explain the receipt | Explains only “it tracks agents” or “it is safer” | Accurately explains exact change, permission, rules, safe write, and Git landing in their own words |
| **Workflow fit** | Conflicts with required process or does not use Git this way | Interesting, but requires unresolved process changes | Fits current Git plus parallel-agent workflow with clear insertion point |
| **Behavior change** | Would not change agent count or review behavior | Might reduce some review effort | Says they would run more agents or remove a concrete review checkpoint |
| **Commitment** | No next step | Willing to talk again or forward materials | Names pilot owner, repository/workflow, and rough start date |
| **Hosted value** | No interest in any paid hosted operation | Sees possible value but no buyer or priority | Names at least one paid capability — hosted policy, witness operations, or retention — as a priority for a real buyer |

**Per-team pass:** 10 or more points out of 12, with comprehension = 2 and
commitment = 2. The two required scores prevent a polite but confused or
noncommittal call from counting as demand. Hosted value is scored for the
portfolio gate but is not required for a local-workflow team pass; the hosted
spend decision still requires the separate paid-boundary conditions below.

### Portfolio go/no-go rule before hosted witness operations or M6

Count only qualified teams from section 2. Complete at least three qualified
demand tests before making the decision.

**GO** only when all of the following are true:

1. at least three qualified teams completed the demo and interview;
2. at least 60% of those teams, rounded up and never fewer than two teams,
   pass the per-team scorecard;
3. at least two teams make a concrete pilot commitment; and
4. at least two teams accept the free/paid boundary and identify a paid hosted
   capability they would prioritize. “Accept” means they explicitly say the
   free local/offline boundary is fair or acceptable, even if they disagree
   with a test price.

**NO-GO for hosted witness operations or M6** if any GO condition is not met.
This does not mean the local M5 work failed. It means the team should improve
the demo, ergonomics, audience selection, or packaging before spending on
hosted operations.

Archive the three demo output files with the interview note. Record whether
it was implementation evidence, the elapsed time, the offline result, and the
negative refusal code; never count a self-test run as customer evidence.

Record the result in this table after every call:

| Date | Team/contact | Qualified? | Score /12 | Comprehension | Commitment | Paid capability named | Pass? |
| --- | --- | --- | --- | --- | --- | --- | --- |
|  |  |  |  |  |  |  |  |

## 6. Pricing and boundary test questions

The boundary being tested is fixed for M5:

- **Free and open:** the local `ord` CLI, Git colocation, proof creation, and
  offline verification.
- **Paid candidates:** hosted policy management, hosted witness operations,
  and hosted evidence retention.

Do not present the paid candidates as existing product. They are packaging
hypotheses that may enter Wave 5 or M6 only after local demand is established.
Do not discount, negotiate, or imply a final price during these interviews.

### Boundary-fit questions

1. Which parts of the free local path must remain free for you to trust and
   adopt the tool: the CLI, Git colocation, receipt creation, network-off
   verification, or all of them?
2. If the local path stays useful without an account, does a paid hosted layer
   feel fair or does it feel like a bait-and-switch? Why?
3. Which paid capability is most valuable to you: one place to manage agent
   path and approval rules, independent witness operations, or retained and
   searchable evidence? Which is least valuable?
4. What problem would hosted policy management solve that local policy files
   or repository configuration would not?
5. What problem would independent witness operations solve that your own
   storage and Git hosting do not already solve?
6. How long would you need evidence retained: 30 days, 90 days, one year,
   longer, or only until export? Who needs to search or export it?
7. What evidence may leave a developer machine in your environment? What must
   never leave: source code, keys, prompts, repository metadata, or something
   else?
8. Who would approve payment: you, platform engineering, security, compliance,
   or a central developer-tools budget?

### Price-shape questions

Before using these questions, the founder should fill in test anchors; they
are deliberately blank so this document does not create a pricing decision by
accident.

1. If hosted operations were priced per **developer seat**, would
   `$[amount] / developer / month` be clearly too low, about right, too high,
   or a non-starter? Why?
2. If pricing were per **active parallel agent**, would
   `$[amount] / active agent / month` fit how you think about the value? What
   counts as active?
3. If pricing were per **repository or team**, would
   `$[amount] / repository or team / month` be easier to approve? What usage
   limit would feel unfair?
4. Which included retention period would you expect at that price, and what
   would you expect to cost extra?
5. Would you pay anything if local offline verification remained free? If yes,
   what exactly are you paying for: operations, shared policy, independent
   evidence keeping, retention, support, or administration?
6. What proof of value would you need before procurement: a two-week pilot,
   reduced review hours, more parallel agents, fewer rollback incidents, or an
   exportable evidence report?

### Boundary red flags

Treat these as strong negative signals and probe before scoring hosted value:

- The prospect expects offline verification itself to be hosted or metered.
- The prospect sees no difference between the portable receipt and an ordinary
  CI log.
- The prospect wants a forge replacement rather than Git colocation.
- The prospect cannot name a buyer or operational owner for hosted policy,
  witness operations, or retention.
- The prospect would only pay for model quality, code generation, or agent
  orchestration rather than control and evidence around accepted changes.

## 7. F-01 approval record

After M5-4.4 passes and the founder has rehearsed this script, record the
F-01 decision explicitly:

| Decision | Owner answer/date |
| --- | --- |
| Target segment approved: engineering leaders running 5-20 parallel coding agents alongside Git |  |
| Five-minute script approved for live demand tests |  |
| Success signal approved: the portfolio GO/NO-GO rule in section 5 |  |
| Required script or audience changes before first outreach |  |
| Founder approval for first three demand tests |  |

A missing or qualified approval is still a decision record; write down what is
missing rather than treating silence as approval.

## 8. Claims and conduct guardrails

- Say “early developer preview” when asked about production readiness.
- Do not claim compliance, certification, hardware-backed keys, or a public
  witness network.
- Do not claim GitHub, GitLab, CI, code review, or human judgment is replaced.
- Do not claim the demo prevents every bad agent action. It proves and enforces
  the exact authorization path covered by the demo.
- Do not use customer code, customer keys, or customer repositories in the
  five-minute oracle.
- Record quotes and numbers verbatim where possible. Mark inference as an
  inference.
