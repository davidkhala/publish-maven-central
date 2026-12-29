# davidkhala/publish-maven-central

Composable GitHub Action and pure-Python setup CLI to publish Java / Gradle libraries to **Maven Central** (Sonatype Central Portal) via `com.vanniktech.maven.publish`.

---

## 1. GitHub Action Usage

Pair with [`davidkhala/setup-gradle`](https://github.com/davidkhala/setup-gradle) inside any job so you can freely compose pre/post steps:

```yaml
name: Publish to Maven Central

on:
  release:
    types: [published]
  workflow_dispatch:
    inputs:
      version:
        description: 'Release version (leave empty to use tag or build.gradle default)'
        required: false
        default: ''

jobs:
  publish:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - uses: davidkhala/setup-gradle@main
        with:
          tasks: ''

      - uses: davidkhala/publish-maven-central@main
        with:
          maven-central-username: ${{ secrets.MAVEN_CENTRAL_USERNAME }}
          maven-central-password: ${{ secrets.MAVEN_CENTRAL_PASSWORD }}
          signing-key: ${{ secrets.SIGNING_IN_MEMORY_KEY }}
          signing-key-id: ${{ secrets.SIGNING_IN_MEMORY_KEY_ID }}
          signing-key-password: ${{ secrets.SIGNING_IN_MEMORY_KEY_PASSWORD }}
          version: ${{ inputs.version }}
```

### Subproject (`working-directory`) example

```yaml
      - uses: davidkhala/publish-maven-central@main
        with:
          working-directory: 'my-subproject'
          maven-central-username: ${{ secrets.MAVEN_CENTRAL_USERNAME }}
          maven-central-password: ${{ secrets.MAVEN_CENTRAL_PASSWORD }}
          signing-key: ${{ secrets.SIGNING_IN_MEMORY_KEY }}
          signing-key-id: ${{ secrets.SIGNING_IN_MEMORY_KEY_ID }}
          signing-key-password: ${{ secrets.SIGNING_IN_MEMORY_KEY_PASSWORD }}
```

### Inputs

| Input | Default | Description |
|---|---|---|
| `maven-central-username` | `''` | Central Portal User Token username (or pre-set `ORG_GRADLE_PROJECT_mavenCentralUsername`) |
| `maven-central-password` | `''` | Central Portal User Token password (or pre-set `ORG_GRADLE_PROJECT_mavenCentralPassword`) |
| `signing-key` | `''` | ASCII-armored GPG private key (or pre-set `ORG_GRADLE_PROJECT_signingInMemoryKey`) |
| `signing-key-id` | `''` | 8-character GPG Key ID (optional; or pre-set `ORG_GRADLE_PROJECT_signingInMemoryKeyId`) |
| `signing-key-password` | `''` | GPG private key passphrase (or pre-set `ORG_GRADLE_PROJECT_signingInMemoryKeyPassword`) |
| `version` | `''` | Release version (`-PreleaseVersion=...`); falls back to git tag without leading `v`, or `build.gradle` default |
| `working-directory` | `'.'` | Directory containing the Gradle project |
| `run-checks` | `'true'` | Run `check` task before publishing |
| `publish-task` | `'publishToMavenCentral'` | Gradle publish task to run |
| `gradle-args` | `'--no-configuration-cache'` | Extra arguments passed to Gradle commands |

---

## 2. Pure-Python Setup CLI (`scripts/maven_central_setup.py`)

Automates the one-time onboarding & per-repository setup without needing `gpg`, `brew`, or `pbcopy`:

- **Prerequisites**: Python 3.10+ (`uv run` resolves dependencies automatically via PEP 723, or `pip install -r scripts/requirements.txt`), plus [GitHub CLI (`gh`)](https://cli.github.com/) for `gh secret set`.

### Initialize once (any OS)

```bash
uv run scripts/maven_central_setup.py init
```

- Prompts you to paste your Central Portal User Token XML (`<server>...</server>`).
- Generates a 4096-bit RSA OpenPGP key in pure Python (or reuses an existing private key via `--gpg-key path/to/private.asc`).
- Uploads & verifies the public key on `keyserver.ubuntu.com` via HKP.
- Saves all 5 credentials in an AES-GCM encrypted vault (`~/.config/maven-central-setup/vault.enc`) for multi-client reuse.

### Apply to any repository

Inside a cloned repository (auto-detects `owner/repo` and host from `git remote origin`):

```bash
uv run scripts/maven_central_setup.py apply
```

Or target a specific repository / organization:

```bash
uv run scripts/maven_central_setup.py apply --repo owner/my-java-lib
uv run scripts/maven_central_setup.py apply --org my-org --visibility private
```

Optional helpers:

- `--local-credentials-cache`: cache the 5 credentials into `~/.gradle/gradle.properties` for local publishing.
- `--setup-gradle`: auto-discover `build.gradle`, confirm target(s), preview unified diff, and inline-edit `com.vanniktech.maven.publish` (`0.37.0`) config (supports `--gradle-file` and `--yes`).
- `--setup-workflow`: confirm and write `.github/workflows/maven-central-release.yml` calling `davidkhala/setup-gradle@main` + `davidkhala/publish-maven-central@main` (supports `--workflow-path`, `--working-directory`, and `--yes`).

### Inspect vault metadata

```bash
uv run scripts/maven_central_setup.py inspect --check-keyserver
```
