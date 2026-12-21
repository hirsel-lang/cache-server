"""Exercise the documented grants and settings without a bucket or a listener."""
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def verify(work, image):
    config = work / "config"
    secrets = work / "secrets"
    config.mkdir()
    secrets.mkdir(mode=0o700)
    for name in ("object.key", "read.token", "write.token"):
        (secrets / name).write_bytes(b"fixture-" + name.encode())
    subprocess.run([
        "openssl", "req", "-new", "-x509", "-nodes", "-newkey", "ec",
        "-pkeyopt", "ec_paramgen_curve:prime256v1", "-subj", "/CN=cache.example.org",
        "-addext", "subjectAltName=DNS:cache.example.org",
        "-keyout", secrets / "test.pem", "-out", config / "chain.pem",
    ], check=True)
    subprocess.run([
        "openssl", "pkcs8", "-topk8", "-nocrypt", "-outform", "DER",
        "-in", secrets / "test.pem", "-out", secrets / "tls.key",
    ], check=True)
    settings = json.loads((ROOT / "examples/settings.json").read_text())
    public = "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8"
    settings.update(builders=[public], access_key_id="fixture")

    def check(expected, **changes):
        (config / "settings.json").write_text(json.dumps({**settings, **changes}))
        result = subprocess.run([
            "hirsel", "launcher", "run", image, "--", "settings.json", "65536", "--check",
        ], cwd=work)
        assert result.returncode == expected, (changes, result.returncode, expected)

    check(0)
    check(64, server_bytes=1)
    check(64, upload_bytes=settings["pack_bytes"] - 1)
    check(64, trusted_testers=[dict(key=public, tier="sentinel")])
    check(64, ephemeral_ttl_ms=604800001)
    check(64, misspelled_setting=True)
    (secrets / "write.token").write_bytes((secrets / "read.token").read_bytes())
    check(64)
    print("Production settings accepted and invalid limits, roles, fields and tokens refused.")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="depot-startup-") as directory:
        work = Path(directory)
        image = work / "cache-server"
        subprocess.run(["sh", "examples/build.sh"], cwd=ROOT, check=True)
        shutil.move(ROOT / "cache-server", image)
        verify(work, image)
