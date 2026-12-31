# Releases

## Make a release

The example is version `1.2.0`. The first time, do [Set up once](#set-up-once) and [Try it first](#try-it-first) before this.

1. Make the list of repaired kernels of Red Hat Enterprise Linux 9 anew with `node internal/triage/redhat9.mjs`, run the tests of `internal/triage`, and commit it. The program knows no repair and no release of Red Hat that came later.
2. In [CHANGELOG.md](../CHANGELOG.md), put a heading with the version and the date of today over the changes, and push it to `main`:

   ```md
   ## 1.2.0 - 23 December 2026
   ```

3. On GitHub, open **Actions**. Wait until **Build FlawForge** is green for this commit.
4. In your copy of the repository, give the commit the version. Here it has a `v` in front:

   ```sh
   git switch main
   git pull --ff-only
   git log -1
   git tag -a v1.2.0 -m v1.2.0
   git push origin v1.2.0
   ```

   `git log -1` shows the commit. It has to be the one from step 3.
5. In **Actions**, open **Release FlawForge**. When it is green, the release is on the start page of the repository, under **Releases**.

It is red? See [When it fails](#when-it-fails). Nothing is lost.

You need the rest of this page only now and then.

## When it fails

GitHub sends a mail. Under **Actions**, open the red run. **Annotations** says what is wrong, and the red job shows the step.

- **The network or GitHub had a problem:** choose **Re-run failed jobs**. It goes on where it stopped.
- **It says that the version is released already, or that its image is there already:** leave the tag and use the next version.
- **Another message, and `check` is the red job:** the changelog, the build or the tag is not right. Nothing was published. Correct it on `main`, remove the tag, and begin again with step 3:

  ```sh
  git push origin --delete v1.2.0
  git tag -d v1.2.0
  ```

- **A later job is red, and the program has to change:** do the same.

There is a release only when it is on the GitHub page; that is the last step. Before it, the registry can hold images without a tag and tags that begin with `unreleased-`. Nobody has to remove them.

## Set up once

In **Settings** of the repository, before the first release:

- **Rules > Rulesets > New ruleset > New tag ruleset.** Enforcement status: Active. Bypass list: Repository admin, otherwise you cannot make a release yourself. Target tags: include by pattern `v*`. Tick **Restrict creations**, **Restrict updates** and **Restrict deletions**.
- **General > Releases > Enable release immutability.** Then nobody can move the tag of a release or change its files.

## Try it first

When a change concerns what is stored, or when a finding counts as fixed, test the update from every version that somebody can have. This needs a PostgreSQL that is only for tests, never one with real data. One version takes about 20 minutes:

```sh
TEST_DATABASE_URL=postgres://postgres:postgres@localhost:5432/postgres tests/upgrade/run.sh
```

The top of the script says how to run one part of it. After a release, add its commit to `tests/upgrade/versions.txt`.

Before the first release, and after a change to the workflow, make a pre-release of the version that comes next, such as `v1.0.0-beta.1`. It goes through every step of a real one. Then look at this:

1. All jobs in **Actions** are green, also `image (arm64)`.
2. The release is marked **Pre-release**, and has the text of the changelog, two digests and the SBOM file.
3. Both packages are public. Under **Packages** of the account, the chart (`flawforge/charts/flawforge`) is new with the first release. If it is private, change it in its settings. These have to work without a sign-in:

   ```sh
   docker logout ghcr.io
   docker buildx imagetools inspect ghcr.io/rzvn01/flawforge/server:1.0.0-beta.1
   helm show chart oci://ghcr.io/rzvn01/flawforge/charts/flawforge --version 1.0.0-beta.1
   ```

   The first one lists `linux/amd64` and `linux/arm64`.
4. All commands under [Check a release](#check-a-release) succeed with `version=1.0.0-beta.1`.
5. The chart installs in a test namespace without `image.tag`, and the About page shows `1.0.0-beta.1`. So does the image without Helm:

   ```sh
   docker run --rm --network host -e MODE=demo -e DEMO_DB=:memory: ghcr.io/rzvn01/flawforge/server:1.0.0-beta.1
   ```
6. `latest` has not moved. Before the first release there is none.

Then tag `v1.0.0`, on the same commit if nothing had to change. The pre-release can stay.

## What comes out

| What | Where |
| --- | --- |
| Image for x86-64 and ARM64 | `ghcr.io/rzvn01/flawforge/server:1.2.0` |
| Helm chart with this image as its default | `oci://ghcr.io/rzvn01/flawforge/charts/flawforge`, version `1.2.0` |
| Signatures of both, SBOM of the image, provenance of both | next to them in the registry |
| Release with the text of the changelog, both digests and the SBOM as a file | GitHub |

`latest` of the image and of the GitHub releases is the highest version that is not a pre-release. A later `1.1.5` does not take it from `1.2.0`.

The SBOM is CycloneDX. It lists the Go modules in the program and the npm packages for its pages. The tests run on x86-64. Of the ARM64 image, the workflow only checks that it starts.

## Check a release

This needs [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) 3 and jq.

```sh
version=1.2.0
image=ghcr.io/rzvn01/flawforge/server:$version
chart=ghcr.io/rzvn01/flawforge/charts/flawforge:$version
signer=https://github.com/rzvn01/flawforge/.github/workflows/release.yml@refs/tags/v$version
issuer=https://token.actions.githubusercontent.com
```

Signatures:

```sh
cosign verify "$image" --certificate-identity "$signer" --certificate-oidc-issuer "$issuer"
cosign verify "$chart" --certificate-identity "$signer" --certificate-oidc-issuer "$issuer"
```

SBOM, checked and saved:

```sh
cosign verify-attestation "$image" --type cyclonedx --certificate-identity "$signer" --certificate-oidc-issuer "$issuer" \
  | jq -r .payload | base64 -d | jq .predicate > sbom.cdx.json
```

Provenance, which says from which commit and by which workflow they were built. For the chart, put `"$chart"` in place of `"$image"`:

```sh
cosign verify-attestation "$image" --type slsaprovenance1 --certificate-identity "$signer" --certificate-oidc-issuer "$issuer" \
  | jq -r .payload | base64 -d | jq .predicate.buildDefinition
```

With the [GitHub CLI](https://cli.github.com), after `gh auth login`, this checks the same: `gh attestation verify "oci://$image" --repo rzvn01/flawforge`.

Each `cosign` command says in its first lines what it checked. When something is wrong it prints `Error:` instead.

A tag can move. To run exactly what was checked, add the digest that `cosign verify` prints: `image.tag: 1.2.0@sha256:...` for Helm, `FLAWFORGE_IMAGE=ghcr.io/rzvn01/flawforge/server:1.2.0@sha256:...` for Docker Compose. Helm takes the chart as `oci://ghcr.io/rzvn01/flawforge/charts/flawforge@sha256:...`, without a version in front of the digest.

## Take back a release

People may have it already, so the way out is a higher version. Until it is there:

1. On GitHub, edit the release: say in its text what is wrong, and tick **Set as a pre-release**. Then the release before it is the latest one on GitHub.
2. Move `latest` of the image back to the version before. This needs `docker login ghcr.io` with a classic token that has the right `write:packages`:

   ```sh
   docker buildx imagetools create --tag ghcr.io/rzvn01/flawforge/server:latest ghcr.io/rzvn01/flawforge/server:1.1.0
   ```

3. `helm install` without `--version` still takes the highest version. Only when nobody may install it any more, delete this version of both packages: **Packages** of the account, the package, **Manage versions**. GitHub refuses that for a public version with more than 5,000 downloads.

Going back to an older version is safe only with the backup of the database from before the update.

## What the workflow checks

The [workflow](../.github/workflows/release.yml) waits up to an hour for the build. It stops when

- the tag is not a version, or this version is released already,
- `CHANGELOG.md` has no text for the version,
- the commit is not on `main`, or was not the newest one of a push,
- the build of the commit has failed.

A version with something behind a hyphen, such as `v1.2.0-rc.1`, is a pre-release. It takes the text of the changelog from `## 1.2.0` and never becomes `latest`.

The images in the Dockerfile and the actions in the workflows are fixed by digest. They get corrections only when somebody writes newer ones there, so look at them before a release.
