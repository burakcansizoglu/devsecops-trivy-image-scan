"""Build three non-runnable images and compare their inventories offline."""
import hashlib
import io
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
import zipfile

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "out"
CACHE = OUT / "cache"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def populate(case, work):
    pin = (ROOT / f"{case}.txt").read_text().strip()
    version, sha = re.fullmatch(r"idna==([0-9.]+) --hash=sha256:([a-f0-9]{64})", pin).groups()
    with urllib.request.urlopen(f"https://pypi.org/pypi/idna/{version}/json", timeout=30) as response:
        files = json.load(response)["urls"]
    wheel, = [f for f in files if f["filename"] == f"idna-{version}-py3-none-any.whl"]
    require(wheel["url"].startswith("https://files.pythonhosted.org/"), "Unexpected host")
    with urllib.request.urlopen(wheel["url"], timeout=45) as response:
        data = response.read()
    require(digest(data) == "sha256:" + sha, "Incorrect wheel digest")
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        archive.extractall(work / "site-packages")
    shutil.copyfile(ROOT / "domain.py", work / "domain.py")
    shutil.copyfile(ROOT / "Dockerfile", work / "Dockerfile")
    return version


def inspect_image(archive, work, case):
    # Compare every image file to our staged, hash-checked inputs.
    expected = {"app/" + p.relative_to(work).as_posix(): digest(p.read_bytes())
                for p in work.rglob("*") if p.is_file() and p.name != "Dockerfile"}
    actual = {}
    with tarfile.open(archive) as image:
        manifest, = json.load(image.extractfile("manifest.json"))
        image_id = digest(image.extractfile(manifest["Config"]).read())
        for layer in manifest["Layers"]:
            with tarfile.open(fileobj=io.BytesIO(image.extractfile(layer).read())) as fs:
                for f in fs:
                    if f.isdir():
                        continue
                    require(f.isfile(), "Unexpected entry in test image")
                    actual[f.name.removeprefix("./")] = digest(fs.extractfile(f).read())
    require(actual == expected, "Image files differ from staged inputs")
    # Exercise the byte-identical Python files on the host. No container starts.
    test = "import sys,runpy; sys.path.insert(0,'site-packages'); runpy.run_path('domain.py')"
    result = subprocess.check_output([sys.executable, "-IBS", "-c", test], cwd=work, text=True)
    (OUT / f"{case}.test").write_text(result)
    return image_id, result.strip()


def check_report(report, expected_id, version):
    require(report["Metadata"]["ImageID"] == expected_id, "Report belongs to another image")
    packages = [p for r in report["Results"] for p in r.get("Packages", []) if p["Name"] == "idna"]
    require(len(packages) == 1 and packages[0]["Version"] == version, "Missing or unexpected idna")
    return [v["VulnerabilityID"] for r in report["Results"] for v in r.get("Vulnerabilities", [])]


def run_case(case, work):
    version = populate(case, work)
    archive = OUT / f"{case}.tar"
    metadata = OUT / f"{case}.build.json"
    start = time.monotonic()
    subprocess.run(["docker", "buildx", "build", "--platform", "linux/amd64", "--network=none",
                    "--provenance=false", "--metadata-file", str(metadata), "-t", f"nx-trivy:{case}",
                    "--output", f"type=docker,dest={archive}", "."], cwd=work, check=True, timeout=180)
    build_time = round(time.monotonic() - start, 3)
    image_id, smoke = inspect_image(archive, work, case)
    manifest = json.loads(metadata.read_text())["containerimage.digest"]
    require(json.loads(metadata.read_text())["containerimage.config.digest"] == image_id, "Bad image ID")
    start = time.monotonic()
    report = OUT / f"{case}.json"
    subprocess.run(["trivy", "image", "--input", archive.name, "--cache-dir", "cache",
                    "--scanners", "vuln", "--list-all-pkgs", "--format", "json", "--output", report.name,
                    "--skip-db-update", "--offline-scan", "--skip-version-check", "--disable-telemetry",
                    "--no-progress", "--timeout", "2m"], check=True, cwd=OUT, timeout=150)
    scan_time = round(time.monotonic() - start, 3)
    ids = check_report(json.loads(report.read_text()), image_id, version)
    print(case, smoke, ids, flush=True)
    return dict(case=case, version=version, image_id=image_id, manifest=manifest,
                archive_sha256=digest(archive.read_bytes()), build_seconds=build_time,
                scan_seconds=scan_time, findings=ids, test=smoke)


def main():
    OUT.mkdir(exist_ok=True)
    if "--reuse-db" not in sys.argv:
        subprocess.run(["trivy", "image", "--cache-dir", "cache", "--disable-telemetry",
                        "--skip-version-check", "--download-db-only"], check=True, cwd=OUT, timeout=300)
    db = CACHE / "db" / "metadata.json"
    snapshot = db.read_bytes()
    print("Database updated", json.loads(snapshot)["UpdatedAt"], flush=True)
    results = []
    for case in ("before", "partial", "after"):
        with tempfile.TemporaryDirectory() as work:
            results.append(run_case(case, Path(work)))
        require(db.read_bytes() == snapshot, "Database metadata changed")
    require(len({r["manifest"] for r in results}) == 3, "Expected three different images")
    (OUT / "summary.json").write_text(json.dumps(results, indent=2) + "\n")
    expected = [{"CVE-2024-3651", "CVE-2026-45409"}, {"CVE-2026-45409"}, set()]
    require([set(r["findings"]) for r in results] == expected, "Advisories differ. Review out/*.json")
    print("Verified three image IDs, package versions, domain tests and advisory sets.")


if __name__ == "__main__":
    main()
