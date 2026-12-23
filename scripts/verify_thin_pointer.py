#!/usr/bin/env python3
import argparse, hashlib, os, re, sys
from pathlib import Path

if sys.version_info < (3, 11):  # noqa: UP036
    raise SystemExit("Python >= 3.11 is required.")
sys.dont_write_bytecode = True

def resolve_drive_root(explicit: str | None) -> Path:
    if explicit:
        return Path(explicit).expanduser().resolve(strict=True)
    if env_root := os.environ.get("GOOGLE_DRIVE_CONTROL_ROOT"):
        return Path(env_root).expanduser().resolve(strict=True)
    cloud = Path.home() / "Library" / "CloudStorage"
    if cloud.is_dir():
        for cand in sorted(cloud.glob("GoogleDrive-*")):
            md = cand / "My Drive"
            if (md / "Management_R_D").is_dir() or (md / "Private_Audit").is_dir():
                return md.resolve(strict=True)
    raise SystemExit("DRIVE_SYNC_FAIL: Set GOOGLE_DRIVE_CONTROL_ROOT.")

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--drive-root")
    ap.add_argument("--rel-path", required=True)
    ap.add_argument("--sha256-prefix", required=True)
    ap.add_argument("--expect-token", action="append", default=[])
    args = ap.parse_args()
    pref = args.sha256_prefix.strip().lower()
    if len(pref) < 12 or not re.fullmatch(r"[0-9a-f]+", pref):
        raise SystemExit(f"POINTER_FAIL: invalid sha256-prefix: {pref!r}")
    root = resolve_drive_root(args.drive_root)
    target = (root / args.rel_path).resolve()
    if root not in target.parents or not target.is_file():
        raise SystemExit(f"DRIVE_SYNC_PENDING: missing {target}")
    raw = target.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if not digest.startswith(pref):
        raise SystemExit(f"DRIVE_SYNC_STALE: got={digest[:16]} expected={pref}")
    txt = raw.decode("utf-8")
    for tok in args.expect_token:
        if tok not in txt:
            raise SystemExit(f"POINTER_BINDING_MISMATCH: missing {tok!r}")
    print(f"THIN_POINTER_VERIFIED sha256={digest} path={target}")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
