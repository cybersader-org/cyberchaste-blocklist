# CyberChaste Block List

**Test feed:** Releases in this repository are currently signed with a development key that is shared inside the private development repository. Only test builds of the application trust that key. A production key generated offline will replace it before regular releases use this feed.

This public repository holds the compiled block list releases (`blocklist.ccbl1`, `manifest.json`, `blocklist.json`, and the corresponding normalized source list `domains.txt.gz` in GitHub Releases), the standalone compiler and verification scripts that build and check them, the protected-names list, and the GNU General Public License version 3 text (`LICENSE`). The compiler, build and verification scripts, and other files in this repository are themselves licensed under the GNU General Public License version 3 (`LICENSE`). The CyberChaste application itself is developed in a separate private repository.

## Sources and attribution

Each release combines two open-source adult-content domain lists, both licensed under the GNU General Public License version 3 (GPL-3.0):

- **OISD NSFW**, maintained by Stephan van Ruth ([oisd.nl](https://oisd.nl/), [github.com/sjhgvr/oisd](https://github.com/sjhgvr/oisd)), fetched from `https://raw.githubusercontent.com/sjhgvr/oisd/main/domainswild2_nsfw.txt`.
- **HaGeZi NSFW**, maintained by HaGeZi ([github.com/hagezi/dns-blocklists](https://github.com/hagezi/dns-blocklists)), fetched from `https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/nsfw-onlydomains.txt`.

See [NOTICE](./NOTICE) for the dated summary of changes applied to those lists during compilation (normalisation, deduplication, and adding the `example.com` test canary), and [LICENSE](./LICENSE) for the full GPL-3.0 text.

## Download privacy notice

Compiled block list releases are hosted on GitHub Releases. GitHub can see which IP addresses download `manifest.json` and `blocklist.ccbl1`, so no-logs cannot be claimed for block list downloads.

## Requirements

Rebuilding or checking a release requires:

- Python 3.9 or later
- Java 17 or later (used to run the compiler and Ed25519 signature verification)
- Kotlin command-line compiler (`kotlinc` on `PATH`, or `KOTLINC_BIN` set to its path)
- `curl` (only when fetching fresh copies of the two upstream lists)

## Rebuild an equivalent list from a release's `domains.txt.gz`

Every GitHub Release attaches `domains.txt.gz`, the exact normalised plain-text list of domain names from which `blocklist.ccbl1` was compiled. To rebuild an equivalent unsigned `ccbl1` file from that release's source and verify its structure and protected names:

```bash
python3 build-and-verify.py rebuild --domains domains.txt.gz --out build/rebuilt.ccbl1
```

Because each compile records the current build timestamp in its metadata section and omits the release signature, the rebuilt file is equivalent in domain set, Bloom filter, and exact hash table rather than byte-identical in timestamp and signature bytes.

## Rebuild from the two public upstream lists

To fetch fresh copies of OISD NSFW and HaGeZi NSFW, validate both lists, compile `blocklist.ccbl1`, verify its structure and protected names, and write a source receipt (`blocklist.json`):

```bash
python3 build-and-verify.py build --out build/blocklist.ccbl1
```

The build enforces per-source floors (at least 250,000 distinct valid names from OISD NSFW and 160,000 from HaGeZi NSFW), rejects sources with more than 0.5 percent invalid lines, requires at least 200,000 compiled names, confirms that `example.com` is blocked, and refuses any list that contains a protected host or parent suffix from `protected-domains.txt` or a bare one-to-three-letter ending other than `adult`, `porn`, `sex`, and `xxx`.

## Check a downloaded release

After downloading `blocklist.ccbl1`, `manifest.json`, `blocklist.json`, and `domains.txt.gz` from a GitHub Release, verify the artifact structure, protected names, manifest digest, receipt hashes, and Ed25519 signature against the published public key:

```bash
python3 build-and-verify.py verify blocklist.ccbl1 \
  --manifest manifest.json \
  --receipt blocklist.json \
  --domains domains.txt.gz \
  --pubkey keys/development.public
```

Once the production key is created offline, its public key will also be published under `keys/`.

## Daily feed health check

`.github/workflows/check-feed.yml` runs `check-feed.py` once a day at 08:17 UTC using read-only permissions (`contents: read`) and no secrets. It fetches `releases/latest/download/manifest.json`, checks that `built_at` is younger than 72 hours (3 days), and streams the referenced `blocklist.ccbl1` file to confirm its exact byte size and SHA-256 digest match the manifest. You can run the same check locally with Python 3:

```bash
python3 check-feed.py
```
