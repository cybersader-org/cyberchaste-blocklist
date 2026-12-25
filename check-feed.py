#!/usr/bin/env python3
"""Check that the CyberChaste block list feed is fresh and intact."""
from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import sys
import time
import urllib.error
import urllib.request

DEFAULT_URL = (
    "https://github.com/cybersader-org/cyberchaste-blocklist"
    "/releases/latest/download/manifest.json"
)
MAX_MANIFEST, MAX_LIST = 64 * 1024, 64 * 1024 * 1024
RETRY_CODES = {408, 429, 500, 502, 503, 504}


def fetch(url: str, max_bytes: int, stream_hash: bool = False) -> tuple[bytes, int, str]:
    for attempt in range(3):
        req = urllib.request.Request(url, headers={"User-Agent": "cyberchaste-feed-check/1"})
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                if not stream_hash:
                    data = resp.read(max_bytes + 1)
                    if len(data) > max_bytes:
                        raise RuntimeError("manifest is larger than 64 KiB")
                    return data, len(data), ""
                digest, total = hashlib.sha256(), 0
                while chunk := resp.read(65536):
                    total += len(chunk)
                    if total > max_bytes:
                        raise RuntimeError("file is larger than 64 MiB")
                    digest.update(chunk)
                return b"", total, digest.hexdigest()
        except urllib.error.HTTPError as err:
            if err.code not in RETRY_CODES or attempt == 2:
                raise RuntimeError(f"HTTP {err.code}") from None
        except (urllib.error.URLError, TimeoutError, OSError) as err:
            if attempt == 2:
                raise RuntimeError(str(getattr(err, "reason", err))) from None
        time.sleep(2)
    raise RuntimeError("download failed")


def parse_utc(text: str) -> datetime:
    if not isinstance(text, str) or not text.endswith("Z"):
        raise ValueError("not UTC")
    base, _, frac = text[:-1].partition(".")
    return datetime.fromisoformat(base).replace(
        tzinfo=timezone.utc, microsecond=int((frac + "000000")[:6])
    )


def finish(summary: Path | None, ok: bool, paragraphs: list[str]) -> int:
    text = "\n\n".join(paragraphs) + "\n"
    print(text, file=sys.stdout if ok else sys.stderr, end="")
    if summary is not None:
        heading = "passed" if ok else "failed"
        with summary.open("a", encoding="utf-8") as fh:
            fh.write(f"## Block list feed health check {heading}\n\n{text}")
    return 0 if ok else 1


def fail_broken(summary: Path | None, what: str) -> int:
    return finish(summary, False, [
        what,
        "Devices reject a broken download and keep blocking with their existing list. "
        "If a good list is not published within seven days of a device's current list, "
        'partners will see "Could not confirm filtering" instead of "Still filtering".',
        "Check the latest release files in cybersader-org/cyberchaste-blocklist and "
        "the block list service log on the publishing computer, publish a fresh list, "
        "and re-run this check.",
    ])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest-url", default=DEFAULT_URL)
    parser.add_argument("--now", default=None)
    parser.add_argument("--summary-file", type=Path, default=None)
    args = parser.parse_args()
    now = parse_utc(args.now) if args.now else datetime.now(timezone.utc)

    try:
        raw, _, _ = fetch(args.manifest_url, MAX_MANIFEST)
    except RuntimeError as err:
        return fail_broken(args.summary_file, f"Could not download the latest block list manifest ({err}).")

    try:
        m = json.loads(raw.decode("utf-8"))
        built, url = parse_utc(m["built_at"]), str(m["artifact_url"])
        expected_sha, expected_size = str(m["sha256"]).lower(), int(m["size_bytes"])
        if not url or len(expected_sha) != 64 or expected_size <= 0:
            raise ValueError
    except (UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError, ValueError):
        return fail_broken(args.summary_file, "The latest block list manifest is unreadable.")

    if now - built < -timedelta(seconds=60):
        return fail_broken(args.summary_file, f"The latest block list build date ({built:%Y-%m-%d}) is in the future.")
    if now - built > timedelta(days=3):
        stale = built + timedelta(days=7)
        past = now >= stale
        return finish(args.summary_file, False, [
            f"No new CyberChaste block list has been published since {built:%Y-%m-%d}. "
            f"A new list is normally published every two days, so {'publishing has stopped for more than a week' if past else 'at least one publish was missed'}.",
            (f"Devices keep blocking with their existing list, but the list passed seven days on {stale:%Y-%m-%d}, so partners are now seeing "
             if past else f"Devices keep blocking with their existing list. If no new list arrives before {stale:%Y-%m-%d}, partners will start seeing ")
            + '"Could not confirm filtering" instead of "Still filtering".',
            "Check that the publishing computer is on and online, read its block list service log "
            "to see why the upload stopped, publish a fresh list, and re-run this check.",
        ])

    try:
        _, size, sha = fetch(url, MAX_LIST, stream_hash=True)
    except RuntimeError as err:
        return fail_broken(args.summary_file, f"Could not download the latest block list file ({err}).")
    if size != expected_size:
        return fail_broken(args.summary_file, f"The latest block list file size does not match manifest.json (expected {expected_size:,}, got {size:,} bytes).")
    if sha != expected_sha:
        return fail_broken(args.summary_file, f"The latest block list file does not match manifest.json in SHA-256 (expected {expected_sha}, got {sha}).")
    return finish(args.summary_file, True, [
        f"PASS: block list built {built:%Y-%m-%dT%H:%M:%SZ} matches manifest ({size:,} bytes, sha256 {sha})."
    ])


if __name__ == "__main__":
    raise SystemExit(main())
