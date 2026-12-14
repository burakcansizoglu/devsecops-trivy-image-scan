# Trivy image scanning · one dependency, two fixes

Would you merge a change to `idna==3.7`? The first finding says 3.7 is fixed. The next one has a different answer.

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
