# Self-Hosted CI Runner

Heavy Rust compilation, test, MSRV, and deep verification jobs in this repository run on a self-hosted GitHub Actions runner instead of GitHub-hosted cloud runners.

## Expected Runner Label

- **Label:** `self-hosted` (the default label applied automatically when registering a GitHub Actions runner).
- **Workflows using `self-hosted`:**
  - `.github/workflows/ci.yml` (`rust`, `msrv`, `mutants-pr-diff`)
  - `.github/workflows/verification-deep.yml` (manual `workflow_dispatch`; daily `schedule` is disabled)
- **Workflows remaining on GitHub-hosted runners:**
  - `workflow-lint.yml`, `security-audit.yml`, `docs-pages.yml`, `rustdoc-pages.yml`, `release.yml`, and `sibling-repin.yml`.

## Required Local Tools

Install these tools on the machine hosting the runner:

- **Rust toolchain (`rustup`)**: Workflows run `rustup install` using `rust-toolchain.toml`, add `wasm32-unknown-unknown`, and check MSRV (`1.89`).
- **`cargo-nextest`**: Required for workspace release and `--all-features` test runs (also installed via `taiki-e/install-action` if not already on `PATH`).
- **`python3`**: Required for sibling pin checks and recovery-code test vector validation.
- **Optional (for `verification-deep.yml` / `mutants-pr-diff`)**: `cmake`, `pkg-config`, OpenSSL headers (`libssl-dev` on Debian/Ubuntu or `openssl` via Homebrew on macOS), `cargo-mutants`, `kani-verifier`, and nightly Rust with `miri`/`rust-src`.

## Local Machine Protections

- System package installation steps (`sudo apt-get`) are gated behind `if: runner.environment == 'github-hosted'` so CI never modifies system packages on your machine.
- `Swatinem/rust-cache` is gated behind `if: runner.environment == 'github-hosted'`, keeping your local `~/.cargo` cache untouched and fast.
- Scheduled runs on `verification-deep.yml` are disabled; trigger deep verification manually with `workflow_dispatch` when desired.

## Registering the Runner

1. Open **Settings → Actions → Runners → New self-hosted runner** in `joshlacal/labyrinth`.
2. Download and unpack the GitHub Actions runner package for your OS/architecture.
3. Configure the runner (the `self-hosted` label is added automatically):
   ```bash
   ./config.sh --url https://github.com/joshlacal/labyrinth --token <REGISTRATION_TOKEN>
   ```
4. Start the runner interactively or install it as a background service:
   ```bash
   ./run.sh
   # Or as a service:
   ./svc.sh install && ./svc.sh start
   ```
