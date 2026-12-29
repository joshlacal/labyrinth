# Self-Hosted CI Runners (Optional Opt-In)

All default CI, pull request, push, and daily scheduled verification runs continue to use GitHub-hosted platform runners (`ubuntu-latest` / `ubuntu-24.04` for Linux jobs and `macos-15` for macOS jobs). Ordinary contributors and PRs do **not** need a self-hosted runner.

When you want to run heavy compilation, tests, or deep verification locally, you can explicitly opt in via manual `workflow_dispatch` inputs that enforce platform-specific runner labels.

## Platform-Qualified Opt-In Matrix

| Workflow | Default Runner(s) | `workflow_dispatch` Opt-In Input | Self-Hosted Runner Labels | Jobs Affected |
| --- | --- | --- | --- | --- |
| `.github/workflows/ci.yml` | `ubuntu-latest` (`changes`, `rust`, and `mutants-pr-diff` stay on `ubuntu-24.04`) | `use_self_hosted_linux` (`false`) | `["self-hosted", "linux"]` | `rust-tests`, `msrv` |
| `.github/workflows/verification-deep.yml` | `ubuntu-24.04` (including daily `schedule`) | `use_self_hosted_linux` (`false`) | `["self-hosted", "linux"]` | `kani`, `miri`, `mutants`, `proptest-deep` |
| `.github/workflows/verification-deep.yml` | `macos-15` (including daily `schedule`) | `use_self_hosted_macos` (`false`) | `["self-hosted", "macOS"]` | `dudect-macos` |

### Required Opt-In Guards

A job will only schedule on a self-hosted runner when **all** of the following conditions hold simultaneously:

1. **Manual trigger:** `github.event_name == 'workflow_dispatch'`
2. **Upstream repository:** `github.repository == 'joshlacal/labyrinth'` (forks always stay on GitHub-hosted runners)
3. **Default branch ref:** `github.ref == 'refs/heads/main'` (non-main branches and tags always stay on GitHub-hosted runners)
4. **Explicit repository variable:** `vars.ENABLE_SELF_HOSTED_RUNNERS == 'true'` (unset/missing or any other value falls back to GitHub-hosted runners)
5. **Platform-qualified input:** `inputs.use_self_hosted_linux` or `inputs.use_self_hosted_macos` is explicitly set to `true` (both default to `false`)

- `push`, `pull_request`, `schedule`, non-main refs, forks, and default `workflow_dispatch` runs always use GitHub-hosted runners (`ubuntu-latest`, `ubuntu-24.04`, `macos-15`).
- The labels `self-hosted`, `linux`, and `macOS` are standard built-in labels automatically applied by the GitHub Actions runner for its host OS.
- Lightweight workflows (`workflow-lint.yml`, `security-audit.yml`, `docs-pages.yml`, `rustdoc-pages.yml`, `release.yml`, and `sibling-repin.yml`) stay strictly on GitHub-hosted runners.
- Regression coverage for missing/false `ENABLE_SELF_HOSTED_RUNNERS`, false/missing inputs, non-main refs, other events, and forks is enforced by `python3 .github/scripts/test-self-hosted-runners.py`.

## Required Local Tools

Install the prerequisites matching the platform runner you opt into:

### Linux Runner (`["self-hosted", "linux"]`)
- **Rust toolchain (`rustup`)**: Workflows run `rustup install` using `rust-toolchain.toml`, add `wasm32-unknown-unknown`, and check MSRV (`1.89`).
- **`cargo-nextest` and `cargo-machete`**: Used by `ci.yml` (installed via `taiki-e/install-action` if not already on `PATH`).
- **`python3`**: Required for sibling pin checks and recovery-code test vector validation.
- **Verification tools (for `verification-deep.yml`)**: `cmake`, `pkg-config`, OpenSSL headers (`libssl-dev`), `cargo-mutants`, `kani-verifier`, and nightly Rust with `miri`/`rust-src`.

### macOS Runner (`["self-hosted", "macOS"]`)
- **Rust toolchain (`rustup`)**: Workflows run `rustup install` using `rust-toolchain.toml`.
- **Xcode Command Line Tools**: C compiler/linker toolchain required for building release tests in `dudect-macos`.

## Local Machine Protections

- System package installation steps (`sudo apt-get` in `verification-deep.yml`) are gated behind `if: runner.environment == 'github-hosted'` so opt-in self-hosted runs never modify system packages on your machine.
- `Swatinem/rust-cache` is gated behind `if: runner.environment == 'github-hosted'` on opt-in jobs, keeping your local `~/.cargo` cache untouched.
- `kani` installs the pinned toolchain without running `rustup default`, leaving your host's default Rust toolchain unchanged.

## Registering a Runner

1. Open **Settings → Actions → Runners → New self-hosted runner** in `joshlacal/labyrinth`.
2. Download and unpack the GitHub Actions runner package for your OS/architecture.
3. Configure the runner (the `self-hosted` and OS labels `linux` or `macOS` are added automatically):
   ```bash
   ./config.sh --url https://github.com/joshlacal/labyrinth --token <REGISTRATION_TOKEN>
   ```
4. Start the runner interactively or install it as a background service:
   ```bash
   ./run.sh
   # Or as a service:
   ./svc.sh install && ./svc.sh start
   ```
5. When ready to allow manual `workflow_dispatch` runs on `main` to opt into the runner, set the repository variable `ENABLE_SELF_HOSTED_RUNNERS` to `true` under **Settings → Secrets and variables → Actions → Variables** (removing it or setting it to `false` immediately forces all runs back to GitHub-hosted runners).
