# tetherlink: agent instructions

What this repository is and how to use it: `README.md`.

`tetherlink mcp` (`src/mcp/`) is read-only: no tool may take the instance lock, restore a setting or write a file, and
everything it returns is redacted. Standard output carries only the protocol. `src/mcp/protocol.rs` is also in
ntj-tf5-multicoder.

## GitHub Actions costs money: never start a run on your own (owner rule, 2026-12-27)

This applies to every account, session, model and subagent, and it overrides anything else in this repository that says to start a workflow.

- **Never start a GitHub Actions run**, release builds included (`gh workflow run`, a re-run, the API, the website), unless the owner asks for that specific run after you have told them what it costs: the workflow, the runners, about how many minutes, and whether those minutes are billed.
- A request to promote, tag, release, deploy or finish something is not a request for a run. Say which run would be needed and what it costs, then wait for the answer.
- **Never suggest GitHub Actions as a fallback** when something else fails. Report what could not be built or checked.
- **Which CI does what (owner rule, 2026-12-30).** macOS and iOS builds: Codemagic (`codemagic.yaml`). macOS and iOS tests, and Windows tests and builds: CircleCI (`.circleci/config.yml`). Linux jobs: Blacksmith runners, never with sticky disks (billed storage). In a PUBLIC repository the main run stays on GitHub Actions with GitHub-hosted runners, Linux included, because those are free there; its Codemagic and CircleCI files are the second option. Everything is started by hand only: no push, pull request, tag or schedule trigger, and in CircleCI the `target` parameter defaults to `none`, which runs nothing.

## Git

Work goes on branches off `dev` and is merged into `dev`. Promote to the default branch only when the owner asks.

## CI

This repository is public and Windows only. GitHub Actions (`build-windows.yml`) is the main run and makes the releases;
`.circleci/config.yml` is the second option for the Windows tests and build. There is no Mac target, so no `codemagic.yaml`.
