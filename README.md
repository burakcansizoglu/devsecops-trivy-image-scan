# Should this image pass the Trivy scan?

Build or pull one candidate, scan that exact image and use the exit code to decide whether to continue. [See the real Trivy tables and the release decision](https://www.nextrazen.com/blog/nextrazen-blog-2/why-the-first-fix-left-one-cve-in-our-trivy-image-scan-12).

<p align="center"><img src="docs/sdlc.png" width="460" alt="Scan after build or pull. Block on a matching vulnerability, hold on errors and pass the same image to later checks on success."></p>

## Check an image you already have

Use Bash, Docker and a verified Trivy CLI on a trusted runner. From a clean checkout, set `IMAGE` to a local image ID and choose an unused output path. For example, with an image you already built as `orders:ci`, run the following in a fresh shell. Use a single-platform image for the architecture you plan to release.

```bash
set -euo pipefail
IMAGE=$(docker image inspect --format '{{.Id}}' orders:ci)
test ! -e candidate.tar
docker image save -o candidate.tar "$IMAGE"
bash ci/scan.sh
```

[ci/scan.sh](ci/scan.sh) calls `trivy image` with `--scanners vuln --severity MEDIUM,HIGH,CRITICAL --exit-code 10`. This is the policy used in the exercise. Adjust it to your risk tolerance. The runner needs access to Trivy's advisory database. The selected severities limit the displayed results. Keep a separate unfiltered report for triage.

| Status | Meaning | Next action |
|---|---|---|
| 0 | Scan completed with no matching findings | Confirm coverage and pass the same artifact to the next check |
| 10 | One or more findings match the selected severities | Fix the dependency or base, rebuild and rescan |
| Other failure | No usable decision | Hold the release and inspect the runner log |

The script checks for a missing or empty archive before calling Trivy. It preserves the scanner exit code. It does not check database age, completeness, image signatures or approval. Enforce those controls separately.

## Choose a CI example

These are **fragments** for existing pipelines. The repository does not enable any workflow. Keep the candidate and the scan on the same runner, using a fresh workspace. Set `IMAGE` to the local image ID in your existing build job after build or pull. Preinstall Bash, Docker and a verified CLI. Supply a trusted copy of the script, configure the job as required and protect the workflow from unreviewed changes. Never give untrusted changes access to a privileged runner.

- [GitHub Actions](ci/github-actions.yml) goes under the existing job’s `steps` after checkout and build.
- [GitLab CI](ci/gitlab-ci.yml) shows a job. Merge its script into your build job or load the exact image on that runner. A different job may get an empty workspace.
- [Jenkins](ci/Jenkinsfile) goes inside Declarative Pipeline `stages` on the same agent.

<p align="center"><img src="docs/pipelines.png" width="455" alt="Choose one CI system. All three examples call the same scan script against candidate.tar."></p>

The two commands were exercised locally against the original and updated lab images. The hosted workflows are examples. They only print a message on success. No registry push or deployment is configured. If promotion runs on another machine, pass an immutable digest or a verified copy of the same archive. Remove the generated `candidate.tar` when finished.

## Why we rebuilt twice

This small lab builds three Linux/amd64 image archives from scratch. Each contains a complete, hash-checked Python wheel unpacked under `/app/site-packages` and a small domain conversion check. There is no operating system, Python interpreter or entrypoint in the images. Nothing is pushed to a registry or deployed.

| Input | idna | Advisories observed on 14 December 2026 |
| --- | --- | --- |
| [before.txt](before.txt) | 3.6 | CVE-2024-3651 and CVE-2026-45409 |
| [partial.txt](partial.txt) | 3.7 | CVE-2026-45409 |
| [after.txt](after.txt) | 3.22 | None for the package with that database |

The [first advisory](https://github.com/advisories/GHSA-jjg7-2v4v-x38h) lists 3.7. The [later advisory](https://github.com/advisories/GHSA-65pc-fj4g-8rjx) lists 3.15. We chose [3.22](https://pypi.org/project/idna/3.22/) as a compatible candidate. Check the Python floor and every advisory before picking a version.

<p align="center"><img src="docs/scan-fix-rescan.png" width="510" alt="Follow the package to the base or application build, then rescan and verify its version and advisory status."></p>

## Reproduce the comparison

Use an isolated Linux or WSL development environment with Python 3.10+, Docker with Buildx, and a [verified Trivy CLI](https://trivy.dev/docs/latest/getting-started/signature-verification/) on PATH. The optional report examples use jq. We used [Trivy 0.77.0](https://github.com/aquasecurity/trivy/releases/tag/v0.77.0), Buildx 0.38.1 and BuildKit 0.35.2. Allow space for the Trivy DB (about 2 GB here), downloads and build cache. Keep credentials and production data out of the lab.

From the repository root, create a dedicated builder with a fresh name. The commands below assume Bash. If the name already exists, choose another name before proceeding. Only remove a builder you created.

```bash
export BUILDX_BUILDER="trivy-idna-$$"
docker buildx create --name "$BUILDX_BUILDER" --driver docker-container \
  --driver-opt image=moby/buildkit:buildx-stable-1@sha256:806a47f64ca083ba5729962932a9a5221cce2caf09948e20e671161835091f0c
docker buildx inspect "$BUILDX_BUILDER" --bootstrap
python3 -IB lab.py
python3 -B test_report.py
```

Run each step only after the previous one succeeds. The first run downloads a database. To reuse that same snapshot for another comparison, run `python3 -IB lab.py --reuse-db`. This still fetches the pinned wheels from PyPI. The lab accepts only the expected wheel hashes, runs no package installer and uses no third-party Python helpers. **It does run the included small script with each unpacked library on the host** using a normal example domain and isolated Python. Keep this exercise on a disposable runner. Use maintained versions in your applications.

[lab.py](lab.py) checks every archived file against the staged inputs and matches each Trivy image ID to the Buildx configuration digest. It compares all three package inventories before checking the advisory sets. It writes `out/summary.json` with manifest digests, config IDs, archive hashes and timings. Timestamps can change image digests on a repeat build. The advisory database can change too. An unexpected result stops the comparison so you can review the new report.

## Read the evidence

```bash
cd out
jq '.Results[].Vulnerabilities[] |
  {PkgName, InstalledVersion, VulnerabilityID, FixedVersion}' before.json
jq -r '.Results[].Packages[] | [.Name, .Version, .FilePath] | @tsv' after.json
cat after.test
cd ..
```

The exercise expects the original and partial findings, so the script checks the JSON reports itself. For a separate demonstration of a failing exit status, this command should return 10 on the original archive. A scanner failure needs investigation separately.

```bash
trivy image --cache-dir out/cache --skip-db-update --offline-scan \
  --scanners vuln --exit-code 10 --disable-telemetry --skip-version-check \
  --input out/before.tar
```

[test_report.py](test_report.py) checks the real final report, then verifies rejection of missing inventory, a version mismatch and an unrelated image ID. A zero count alone cannot show whether Trivy recognized a replacement package. The exercise tests one input and package metadata. It cannot establish runtime safety, exploitability or service compatibility.

## Clean up

In the same shell after a successful builder creation, remove that dedicated builder and its cache, then unset the selection.

```bash
docker buildx rm "$BUILDX_BUILDER"
unset BUILDX_BUILDER
```

Keep any reports you need. Remove only the generated `out/` directory from this checkout when finished. It holds the database, report files and three local image archives. The driver image may remain cached in Docker. Leave shared images and other builders alone.

## License

[MIT](LICENSE) covers the original lab files. Trivy, BuildKit and idna are separate upstream projects and retain their own licenses. The repository contains no upstream binaries or wheel files.
