# davidkhala/publish-maven-central

Composable GitHub Action to publish Java / Kotlin / Android libraries to **Maven Central** (Sonatype Central Portal), with optional post-publish CDN sync polling (`wait-until`).

Pair with [`davidkhala/setup-gradle`](https://github.com/davidkhala/setup-gradle) inside any job, or call it from a Reusable Workflow such as [`davidkhala/java-common/.github/workflows/maven-central-publish.yml`](https://github.com/davidkhala/java-common/blob/master/.github/workflows/maven-central-publish.yml).

---

## Usage

### Standalone Step (with `davidkhala/setup-gradle`)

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
          run-checks: 'true' # optional: poll repo1.maven.org every 30s until live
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

---

## Inputs

| Input | Default | Description |
|---|---|---|
| `maven-central-username` | `''` | Central Portal User Token username (or pre-set `ORG_GRADLE_PROJECT_mavenCentralUsername`) |
| `maven-central-password` | `''` | Central Portal User Token password (or pre-set `ORG_GRADLE_PROJECT_mavenCentralPassword`) |
| `signing-key` | `''` | ASCII-armored GPG private key (or pre-set `ORG_GRADLE_PROJECT_signingInMemoryKey`) |
| `signing-key-id` | `''` | 8-character GPG Key ID (optional; or pre-set `ORG_GRADLE_PROJECT_signingInMemoryKeyId`) |
| `signing-key-password` | `''` | GPG private key passphrase (or pre-set `ORG_GRADLE_PROJECT_signingInMemoryKeyPassword`) |
| `version` | `''` | Release version (`-PreleaseVersion=...`); falls back to git tag without leading `v`, or `build.gradle` default |
| `working-directory` | `'.'` | Directory containing the Gradle project |
| `publish-task` | `'publishToMavenCentral'` | Gradle publish task to run |
| `gradle-args` | `'--no-configuration-cache'` | Extra arguments passed to Gradle commands |
| `run-checks` | `'false'` | Poll Maven Central CDN after publishing until published artifact(s) return HTTP `200` |
| `check-interval-seconds` | `'30'` | Polling interval in seconds when `run-checks` is `'true'` |
| `check-timeout-seconds` | `'1200'` | Maximum seconds to wait for Maven Central CDN sync when `run-checks` is `'true'` |
| `check-coordinates` | `''` | Optional comma/newline-separated `groupId:artifactId:version` list (auto-discovered from `*/build/publications/*/pom-default.xml` when empty) |
| `check-repo-url` | `'https://repo1.maven.org/maven2'` | Maven repository base URL to poll for CDN sync |
