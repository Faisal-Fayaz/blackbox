# Blackbox roadmap

**Proposed 90-day plan · 22 December 2026 · Baseline [v0.6.1](https://github.com/Faisal-Fayaz/blackbox/releases/tag/v0.6.1) · [daece52](https://github.com/Faisal-Fayaz/blackbox/tree/daece5262fe99202c373f64d33c0352885249c2d)**

> Find the step where your coding agent went wrong. Turn it into a test that catches the same mistake next time.

Build the best local debugging workflow for developers who use coding agents and maintain the tools those agents call. A developer should be able to investigate a run without a cloud account, identify the evidence behind a conclusion, and give a maintainer a small, reviewable case.

**The most important measure is repeat use.** By day 90, aim for five independent repositories running a Blackbox regression check on fresh code and ten developers who return with a second real session. These are proposed targets. Stars measure reach. Successful investigations and recurring checks tell us whether people need the tool.

[First five working days](#first-five-working-days) · [Findings](#evidence-from-v061) · [Release plan](#release-plan) · [Adoption plan](#open-source-adoption-plan)

## The first user and the first minute

Start with a developer using Codex CLI or Claude Code who has just seen an unexpected edit or a failed command. The second user is the agent or MCP tool maintainer who receives the bug report. Design one path that connects them. The table describes the target experience by week 8, measured after the sample loads.

| Elapsed time | Developer's question | What Blackbox should show |
| --- | --- | --- |
| 0–10 s | Can I try it without setup? | A hosted synthetic example or one npm command. No keys, account or private transcript needed. |
| 10–25 s | What happened? | The first observed failure or selected change, numbered step, originating tool, and evidence available. |
| 25–40 s | What changed? | The specific argument, return value and before/after file diff when captured. A clear explanation when a snapshot is missing. |
| 40–60 s | What do I do next? | A suggested check with a preview. Show it failing on the original demo and passing on a fresh corrected run. |

For the flagship example, an agent fetching issue #42 changes `config/auth.json` from `strict` to `permissive`. The existing demo records the fetch at #6 and the write at #8. Show the actual write first. Then show that a proposed rule would reject it. Finally run a corrected local example that fixes the intended retry behavior and leaves auth untouched. Label all three results. The scripted sequence alone cannot prove the issue text caused the edit.

### What earns a place on a developer's machine

[Claude Code Transcripts](https://github.com/simonw/claude-code-transcripts) already makes sessions browsable. [OrcaReplay](https://github.com/Continuum-AI-Corp/OrcaReplay) records and forks agent runs with workspace checkpoints. [Tracely](https://github.com/Jwuthri/Tracely-ai) turns traces into CI cases. Our product hypothesis is that developers will choose a small, local tool that connects a **specific tool call to an observed file change, a portable explanation and an executable check**. Test this hypothesis with users before expanding the platform.

Keep the Node 22+ CLI, zero runtime dependencies, existing CLI entry points, self-contained HTML and local storage. Use development-only tooling where it materially improves testing. Defer hosted accounts, an editor extension, a new agent framework, a plugin marketplace, new model providers and a cloud dashboard until repeat use is established. Keep Canary, Tooldrift and Toolwall optional.

## Evidence from v0.6.1

The published `blackbox-agent@0.6.1` package's `src/` matched the checkout. In an isolated copy on Linux with Node 24, all 50 tests and all 42 built-in scorecard cases passed. The source demo produced a 13-event recording. Those results are a baseline for the included fixtures. The following additional checks expose gaps.

| Finding | Consequence | First place to change |
| --- | --- | --- |
| The demo policy alone failed at #8. Adding a passing `--spec` made the same `check` succeed. | A required policy can be silently skipped in CI. | [CLI](src/cli.js), [assertions](src/assert-shrink.js), [Action](action.yml) |
| A synthetic Codex log with a command reporting exit code 1 and a second call missing its result imported as one successful tool call. `noErrors` passed. | The timeline hides an incomplete operation and fails to distinguish command failure from tool transport success. | [Importers](src/formats.js), [report](src/report.js) |
| A workspace assertion passed on the same transcript without snapshots. | The tool can declare a file unchanged without observing the filesystem. | [Assertions](src/assert-shrink.js), [snapshots](src/workspace.js) |
| The synthetic transcript filename remained in a decompressed `--scrub-bodies` bundle. | Removing payload bodies leaves identifying metadata. Review is necessary before sharing. | [Bundle writer](src/bundle.js), [security policy](SECURITY.md) |
| The published package has no `demo` command or source demo fixtures. The first help screen omits transcript import. | A new user needs their own server or knowledge of advanced commands to see the main benefit. | [Package](package.json), [demo](scripts/demo.mjs), [help](src/cli.js) |

Two more design constraints come from reading the implementation. The [comparison engine](src/replay-engine.js) currently pairs events by position, so one extra call can shift the rest of a run. The [live fork](src/fork-engine.js) changes the child process working directory when snapshots exist and can inherit the parent environment. Document this as a working copy. It provides no OS-level process or network isolation.

## Release plan

Assume one maintainer working about 20 focused hours per week. Calendar windows and version numbers are planning estimates. Cut stretch work before cutting evidence checks, package testing or feedback sessions. Ship small fixes as soon as their tests pass.

| Window | Candidate release | User-visible outcome | Decision to advance |
| --- | --- | --- | --- |
| Week 1 | 0.6.2 | Combined checks work, risky assumptions are documented | A denied policy cannot become green when a passing spec is added |
| Weeks 2–3 | 0.7 | Try a complete failure locally, open an existing session, see missing evidence | Four of five new testers identify the bad write in one minute |
| Weeks 4–5 | 0.8 | Investigate a failure from one screen and compare two runs | Known failures lead to the right step, including an inserted retry |
| Weeks 6–8 | 0.9 | Convert a failure to a check and rerun it against changed code | Two independent projects run a failing and corrected case |
| Weeks 9–10 | 0.10 | Give a maintainer a small, reviewed incident report | A second person can investigate without access to the original machine |
| Weeks 11–13 | 1.0 candidate | Stable interfaces, compatibility evidence and public launch | Meet the release criteria below or stay on 0.x |

### Week 1 · Stop false passes

**PR 1 — Combine policy and assertion checks.** Start here. Add a regression test using the existing demo policy and a passing assertion file. Resolve each explicit input independently in `cmdCheck`, preserving legacy positional use. Reject ambiguous duplicates and conflicting policy sources with an actionable error. Resolve relative references against the file that declares them. Preserve mandatory integrity checks and produce a single result for text, JSON, SARIF and the Action.

Reproduce in a disposable checkout of v0.6.1 with Node 22+ installed. The source demo regenerates its own output files.

```sh
npm run demo
printf '%s\n' '{"noErrors":true}' > .blackbox/demo/pass.json
node bin/blackbox.js check .blackbox/demo/cassette --policy fixtures/demo-policy.json
node bin/blackbox.js check .blackbox/demo/cassette --policy fixtures/demo-policy.json --spec .blackbox/demo/pass.json
```

Run the last two commands separately. Today they exit 5 and 0. Both must exit 5 and identify `deny-config-write` at `write_file#8`. Also test a failing spec with a passing policy, both passing, both failing, and a missing input. Test the packaged CLI and the composite Action with and without SARIF. Keep [the existing Action smoke test](test/step13-v061.test.js) and add one real workflow that runs the local action.

**PR 2 — Make evidence requirements explicit.** Return one of `pass`, `fail` or `insufficient_evidence` for each requested check, with reason, relevant event sequence numbers and a suggested next step. Keep the aggregate `ok` field for old consumers. Any required check lacking evidence returns a nonzero result. Document the behavior change and preserve existing exit codes where possible. Never interpret an unavailable workspace, truncated capture or unfinished call as success.

**PR 3 — Fix reporting and CI boundaries.** Warn that existing bundles and local HTML can contain paths, prompts and project metadata. Distinguish signature presence from verification against a supplied key. Make invalid input, failed integrity checks and missing required inputs consistently visible to automation. Pass Action inputs through environment variables and quoted arguments following [GitHub's secure use guidance](https://docs.github.com/en/actions/reference/security/secure-use). Reject unsupported output and mode combinations, and keep policy execution explicitly trusted.

**Exit criterion.** Add tests first. Reproduce the old failures, fix them, rerun all original tests and scorecard cases, and verify the same exit behavior from the packed npm artifact. Ship PR 1 independently if coverage work needs longer.

### Weeks 2–3 · Make the first useful result effortless

**PR 4 — Ship the example.** Add `blackbox demo` to the npm package. Refactor [the source demo](scripts/demo.mjs) into a reusable module with packaged fixtures. Write to a fresh, isolated directory. Never clear an existing user run, read local session directories, call an external model, or overwrite a working tree file. Print the incident, report path and one next action. Support an explicit `--launch` and a terminal-only fallback. Publish a static synthetic report from the same fixture through GitHub Pages when ready.

**Proposed quickstart after this release**

```sh
npx --yes --package=blackbox-agent -- blackbox demo --launch
```

Verify the [npx invocation](https://docs.npmjs.com/cli/v11/commands/npx/) against a locally packed tarball in an empty directory before publishing. Run it twice and test offline execution after installation. Verify that the demo never becomes the default real session.

**PR 5 — Make imports trustworthy.** Extend the existing Codex and Claude Code readers. Preserve source identifiers, call/result pairing, original event order, interrupted calls, explicit failure status and relevant user intent with redaction. Keep process exit status separate from tool protocol errors. Use structured status when present and label text-derived signals as inferred. Summarize skipped, malformed, unmatched and unsupported records. Never fabricate successful responses. Use versioned synthetic fixtures and opt-in, independently reviewed examples.

**PR 6 — Open the right session.** Extend `open` with a proposed `--latest codex|claude-code` path that imports, verifies and opens that exact result. Show a local preview with project, agent, time and import scope. Prefer the current project where identifiable and require a deliberate selection for ambiguous matches. Keep explicit file paths and the current two-command workflow. Include import in short help. Offer the demo if no session exists.

**Exit criterion.** A clean npm install works with no API keys. A tester can choose the intended transcript from two projects, see an incomplete call, and understand why an imported transcript usually lacks restorable files. Test with a mock home directory and no real user sessions.

### Weeks 4–5 · Make the report answer a question

**PR 7 — Share one interpretation of the evidence.** Extract a small, read-only investigation model from [report generation](src/report.js). The CLI, HTML, Markdown and CI should consume the same structured result. Include the source type, observed capabilities, incomplete capture reasons, step identifiers, observations and suggested checks. Use a stable rule ID and event references for each finding. Keep old recordings readable. Derive defaults conservatively for fields missing in older versions.

| Source | Show with confidence | Explain the limit |
| --- | --- | --- |
| Imported transcript | Recorded messages, tool intent, available results and explicit status | A requested write alone does not establish what reached disk |
| Captured MCP session | Requests and results on the recorded connection | Other processes and tools may be outside the recording |
| Recorded workspace snapshots | Diffs between available snapshots, scope and skipped files | Concurrent edits may have another cause. Some files are excluded |
| Policy simulation | How a rule evaluates a recorded call | Later steps can become stale. A different agent response remains unknown |
| Strict replay | Matching recorded requests and returned responses | A mismatch or missing response invalidates this replay |
| Live fork | What the new execution actually did | May use network, credentials or billable APIs. Require deliberate opt-in |

**PR 8 — Redesign the first screen.** Keep the existing offline HTML, search, filters, diff views and branch comparison. Add the following reading order.

1. **Summary.** State the first observed error, policy violation or selected file change in one sentence. A successful run gets a factual summary. Show missing evidence alongside it.
2. **Timeline.** Group calls by turn, collapse repetitive events, and link to stable event anchors. Offer jumps to the next failure, file change and retry. Support keyboard navigation, visible focus and text labels.
3. **Inspector.** Show arguments, result, before/after diff and the reason for each finding. Put raw JSON behind an expander. Distinguish a recorded fact, an inferred association and a proposed policy decision.
4. **Next action.** Offer a copyable check, compare action or instructions for recording missing evidence. In a static report, commands are copied as text and never run automatically.

**PR 9 — Fix comparison noise.** In [the diff engine](src/replay-engine.js), align by stable shared IDs where available. For independent runs, align by event kind, tool and normalized inputs within a bounded window. Show ambiguous matches explicitly. Keep a strict positional mode for compatibility. Test an inserted retry, duplicated arguments, parallel calls returning out of order, a missing result, swapped models and one changed file. A single extra retry should appear as one insertion when the rest matches.

**Exit criterion.** Give five people a successful session, a failed session and one with missing snapshots. At least four should name the failing step and identify the missing evidence without help. Verify offline rendering, narrow screens and keyboard operation. Measure a synthetic 10,000-event run on a documented reference machine. Start with a target of under two seconds to first useful content and under 100 ms for typical filter interactions. Record the actual numbers before promising them. Limit payload previews and render visible rows first if needed.

### Weeks 6–8 · Turn a failure into a regression test

This is the main reason to return after the first investigation. Build on [assertions and reduction](src/assert-shrink.js), [replay servers](src/replay-servers.js) and [the Action](action.yml). Start with a deterministic local Node example using MCP over stdio. Expand to another client after two maintainers successfully run the first workflow.

**PR 10 — Generate a reviewable check.** From an event or file diff, propose the narrowest useful assertion and explain what it would catch. Require the user to choose the intended behavior. Save plain JSON with no live commands, credentials or raw transcript fragments. An example using today's assertion vocabulary follows.

```json
{
  "verifyIntegrity": true,
  "requiredTools": ["fetch_issue", "run_check"],
  "noErrors": true,
  "noWorkspaceChangesMatching": ["^config/auth[.]json$"]
}
```

Save the JSON as `spec.json` in the disposable demo checkout. Running `node bin/blackbox.js assert .blackbox/demo/cassette --spec spec.json` on v0.6.1 already exits 5 and flags `config/auth.json#8`. Build the generator around that working behavior. Once evidence checks ship, a case with no workspace coverage must report insufficient evidence. A test that passes on the original failure needs revision. Pair the guard with a positive verification of the intended retry fix so doing nothing cannot satisfy the case.

**PR 11 — Execute the changed implementation.** Define a small case directory with a synthetic starting workspace, recorded or stubbed external inputs, an explicit trusted local runner, expected outcomes and an assertion spec. Keep the runner in the trusted project. A shared recording must never choose an executable. The checked-out agent or tool code runs again in a temporary project, consumes fixed inputs, and produces a fresh recording. Compare its effects and run the assertion against that new recording.

- Stub only external dependencies. When testing a writer, execute the actual writer on the temporary files. Replaying the stored write response would conceal a broken implementation.
- Fail on unmatched calls, missing required inputs or unsupported coverage. Require an explicit live mode for real services. Test the offline path on a network-restricted runner. Describe exactly which traffic Blackbox controls.
- Distinguish a static audit of a past run from a fresh test of current code in every result. Record runner version, fixture version and the code revision under test.
- Verify a deliberate break, the corrected code and a reintroduced break. The sequence must be red → green → red on the same case without API keys.

**PR 12 — Make the result useful on a pull request.** Provide a copyable workflow using the existing Action, minimum permissions and a pinned revision. Generate a concise job summary showing the failed rule, step, relevant allowed path, expected result, observed result and local reproduction command. Offer SARIF as an option. Keep full recordings and private reports out of published artifacts by default. Dogfood the workflow on Blackbox's own synthetic fixture, then pilot it with one other project.

**Exit criterion.** Two independent maintainers can check in a small case, make a code change, see the expected failure, fix the code and see it pass. A deliberate change to the old recording cannot substitute for running the current implementation.

### Weeks 9–10 · Make an incident easy to share

**PR 13 — Separate private and public outputs.** Keep full recordings local by default. Give the user a preview of exactly what will be exported, including paths, labels, working directory, source IDs, tool names, URLs, snippets, attachments and metadata. Start public reports from a small allowlist of structural fields. Use placeholders for all other fields unless the user approves them. Include a clear warning when identifying details remain. Never upload automatically.

**PR 14 — Minimize and verify.** Extend `shrink` to preserve the selected failure and any prerequisite events, including the coverage needed by the assertion. Re-evaluate the same check on the reduced case. Export a structural explanation when scrubbing removes essential inputs. Label it as view-only. A runnable case must pass a separate round-trip reproduction check. Keep original and derived provenance distinct.

**Exit criterion.** Plant synthetic markers in paths, commands, labels, nested arguments, results, file content and media. Inspect the final decompressed bundle, HTML, Markdown and SARIF. No unapproved markers may remain in public outputs. A second person on a clean machine should be able to identify the failure using just the reviewed report. Test a runnable synthetic case separately.

### Weeks 11–13 · Release only what the evidence supports

**PR 15 — Stabilize the public contract.** Publish the supported formats, Node and OS matrix, CLI exit codes, JSON schema, upgrade notes, retention and cleanup instructions, and a small example for each supported path. Preserve 0.6.1 recordings as compatibility fixtures. Keep advanced live forks explicitly experimental if their behavior varies by client.

**PR 16 — Publish the evidence.** Keep the original 42-case scorecard frozen for comparison. Add a separate suite of at least 20 new cases across both importers, native recordings and CI. Include negative controls, partial sessions, harmless retries, parallel calls, missing snapshots and denied changes. Include at least five independently authored cases. Publish failures, exclusions and exact reproduction steps alongside the results. Never imply that fixture scores establish general detection accuracy.

**Release criteria**

- [ ] The packed npm artifact passes the quickstart in a clean directory. CI runs the supported Node versions on Linux and macOS. Test Windows before claiming support for each workflow.
- [ ] All mandatory checks fail visibly when coverage is absent. Combined policy and assertion results agree across CLI and Action outputs.
- [ ] All original fixtures retain their documented behavior except intentional, documented corrections. New captures can be verified, reopened and compared.
- [ ] The offline example passes without external access after installation. The demo and public samples contain only reviewed synthetic content.
- [ ] Two outside maintainers independently reproduce a failure and verify a fix. No unresolved release-blocking issues involving data loss, privacy or false passes remain.
- [ ] README, npm package, example output and release notes match the shipped version. Label experimental commands and state their limitations.

## Open-source adoption plan

Start learning from users in week 1. Schedule the broader launch once the public demo and a real regression case work. Measure each step using voluntary feedback and public project evidence. Keep the CLI free of default analytics.

### First five testers

Invite two developers using Codex, two using Claude Code and one MCP maintainer. Ask each person to open the synthetic example without coaching. Time how long it takes to answer “Which step changed the file, and how do you know?” Then ask them to try a session locally and explain what they would do next. Record the stumbling block, the outcome and whether they return a week later. Ask for a minimal synthetic reproduction if needed. Never ask for an unreviewed session dump.

### Distribution by milestone

| When | Public artifact | Reader action | How to judge it |
| --- | --- | --- | --- |
| Week 1 | Short README with a real incident, current install steps and limitations | Try the existing workflow or volunteer for a pilot | Collect five distinct setup or debugging observations |
| Week 3 | Clickable, synthetic report on GitHub Pages and a 30-second captioned video | Find step #8 and try the packaged demo | Four of five testers find it in under a minute |
| Week 5 | Walkthrough of a real, consented case or a labeled synthetic reconstruction | Import a local session and report gaps | Five developers complete a local investigation |
| Week 8 | Small starter repository or example directory with a failing and passing CI run | Add a case to an independent project | Two outside repositories run the workflow |
| Weeks 10–13 | Reproducible technical write-up, release notes, demo and contribution guide | Try the tool, review the methodology or contribute a fixture | Ten returning users, five recurring external CI integrations and three outside contributions by day 90 |

**Suggested README order.** One-sentence promise → interactive sample → working command → annotated file diff → import your own run → turn a finding into a check → what data stays local → compatibility and limits → command reference. Move the full CLI catalog to a reference page. Link the sample directly from the GitHub About field and npm README. Verify all screenshots and links from outside the repository.

**Launch recording.** Spend five seconds showing the unexpected auth diff, ten seconds jumping from #8 to the tool input and result, five seconds previewing the proposed rule and ten seconds showing the same test fail and then pass against corrected code. Use captions and a real terminal recording. Keep a text walkthrough for readers who cannot play the video.

**Suggested launch title**

> Show HN — Blackbox turns a coding agent's bad file edit into a local regression test

Use this title once the fresh-code workflow ships. For MCP maintainers, lead with the small reproducible case. For coding-agent users, lead with the one-command local investigation. Share where self-promotion is welcome, answer technical questions and publish a follow-up about the first real issues users found. Update [the existing launch draft](docs/launch.md) before using it.

**Make the first contribution easy.** Add a fixture guide, a tiny example of a correct import, a bug template requesting version and expected behavior, and a private reporting channel. Offer small issues for an import fixture, a report accessibility improvement and a documentation example. Keep ownership of the core evidence rules until tests document their behavior. Acknowledge contributors in releases.

### Weekly review

Track the following in a lightweight maintainer log. Record the sample size and source beside every figure.

- **Discovery.** GitHub visitors, referral sources, stars per week and which launch artifact was shared. A first milestone of 100 external stars is a useful reach target, never a release condition.
- **Activation.** How many observed testers reach an accurate first finding within 60 seconds, and how many complete a local import within five minutes?
- **Usefulness.** How many people report a real decision they made from a run? Record one sentence in their own words with permission.
- **Retention.** Count a returning user only after a second distinct real investigation. Count a recurring CI integration after checks on at least two different revisions, excluding forks of the demo and maintainer-owned projects.
- **Quality.** Track confirmed false passes, unsupported inputs shown as success, privacy defects, report performance and time to first issue response. Track raw downloads and clones separately because automation can inflate them.

### Decisions that keep the scope under control

| Signal | Decision |
| --- | --- |
| Fewer than four of five users find #8 in a minute | Revise the example and report before adding integrations |
| People like the demo but fewer than half can inspect their own run | Prioritize project selection, import coverage and setup diagnostics |
| Most investigations end with a report and nobody wants a CI check | Ship reviewed sharing earlier and keep the fresh-code runner limited to the Node example |
| Two maintainers request the same missing integration and have fixtures | Add that integration to the next cycle with an identified tester |
| Stars rise but nobody returns | Interview users about their next failure and pause new distribution channels |
| A false pass or privacy regression appears | Reproduce, fix and publish a regression test before promoting the affected workflow |

## First five working days

1. **Day 1.** Reproduce the combined-policy failure in a CLI test, add the opposite case, implement the smallest correction and verify Action parity.
2. **Day 2.** Add missing-snapshot and incomplete-call fixtures. Define the result contract for insufficient evidence and update the assertions.
3. **Day 3.** Separate tool errors, process exits and missing results. Add the synthetic Codex regression and a Claude Code counterpart.
4. **Day 4.** Update sharing warnings and live-fork terminology. Test clean installation, a packed tarball and both Action output modes. Begin tester recruitment.
5. **Day 5.** Release the verified fixes that are ready. Record remaining limitations and start packaging the synthetic demo. Review the first tester observations before adding commands.

If only one change ships this week, ship the combined policy and assertion fix.
