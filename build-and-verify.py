#!/usr/bin/env python3
"""Build a ccbl1 block list from OISD NSFW and HaGeZi NSFW, or verify a release."""
from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
from functools import lru_cache
import gzip
import hashlib
import itertools
import json
import os
from pathlib import Path
import re
import string
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent
SOURCES = (
    'https://raw.githubusercontent.com/sjhgvr/oisd/main/domainswild2_nsfw.txt',
    'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/nsfw-onlydomains.txt',
)
MIN_NAMES = {SOURCES[0]: 250_000, SOURCES[1]: 160_000}
MIN_RELEASE_NAMES = 200_000
ADULT_ENDINGS = ('adult', 'porn', 'sex', 'xxx')
MAX_SOURCE = 32 * 1024 * 1024
MASK = (1 << 64) - 1


def lookup_hash(name: str, key: bytes = b'cyberchaste-ccbl') -> int:
    """Compute the public SipHash-2-4 lookup hash for a normalized domain."""
    def rotate(x, n):
        return ((x << n) & MASK) | (x >> (64 - n))

    k0, k1 = struct.unpack('<QQ', key)
    a, b = 0x736f6d6570736575 ^ k0, 0x646f72616e646f6d ^ k1
    c, d = 0x6c7967656e657261 ^ k0, 0x7465646279746573 ^ k1
    data = name.encode('ascii') + bytes(7 - len(name) % 8) + bytes([len(name)])
    for offset in range(0, len(data) + 1, 8):
        final = offset == len(data)
        if final:
            c ^= 255
        else:
            word, = struct.unpack_from('<Q', data, offset)
            d ^= word
        for _ in range(4 if final else 2):
            a = (a + b) & MASK
            b = rotate(b, 13) ^ a
            a = rotate(a, 32)
            c = (c + d) & MASK
            d = rotate(d, 16) ^ c
            a = (a + d) & MASK
            d = rotate(d, 21) ^ a
            c = (c + b) & MASK
            b = rotate(b, 17) ^ c
            c = rotate(c, 32)
        if not final:
            a ^= word
    return a ^ b ^ c ^ d


def valid_name(name: str) -> bool:
    labels = name.split('.')
    if len(labels) == 1:
        return name in ADULT_ENDINGS
    if len(name) > 253 or not all(re.fullmatch(r'[a-z0-9_-]{1,63}', label) for label in labels):
        return False
    return not (len(labels) == 4 and all(label.isdigit() and len(label) <= 3 and int(label) <= 255
                                         for label in labels))


@lru_cache(maxsize=1)
def forbidden_hashes() -> dict[int, str]:
    names = (''.join(chars) for n in range(1, 4) for chars in itertools.product(string.ascii_lowercase, repeat=n))
    forbidden = {lookup_hash(name): name for name in names if name not in ADULT_ENDINGS}
    for line in (ROOT / 'protected-domains.txt').read_text('ascii').splitlines():
        if line and not line.startswith('#'):
            if not valid_name(line) or '.' not in line:
                raise ValueError(f'protected-domains.txt has an invalid entry: {line!r}')
            labels = line.split('.')
            for i in range(len(labels)):
                name = '.'.join(labels[i:])
                forbidden[lookup_hash(name)] = name
    return forbidden


def read_list(path: Path) -> bytes:
    if path.is_symlink() or path.parent.is_symlink() or not path.is_file():
        raise ValueError('missing or symlinked block list')
    if not 176 <= path.stat().st_size <= 64 * 1024 * 1024:
        raise ValueError('invalid block list size')
    return path.read_bytes()


def verify_bytes(data: bytes, *, allow_signed: bool, check_freshness: bool) -> tuple[int, str]:
    if not 176 <= len(data) <= 64 * 1024 * 1024:
        raise ValueError('invalid block list size')
    (magic, version, flags, count, bloom, blen, exact, elen, meta, mlen, sig, slen,
     reserved, k, padding, bits) = struct.unpack_from('<8sII10QIIQ', data)
    if (magic != b'ccbl1\0\0\0' or version != 1 or flags or reserved or padding or not count
            or bloom != 96 or not 1 <= k <= 64 or not bits or bits % 64 or blen != 16 + bits // 8
            or exact != bloom + blen or elen != count * 8 or meta != exact + elen
            or not 0 < mlen <= 65536 or sig != meta + mlen or slen != 64 or sig + slen != len(data)
            or (not allow_signed and any(data[sig:]))):
        raise ValueError('invalid ccbl1 structure')
    if count < MIN_RELEASE_NAMES or len(data) < 100_000:
        raise ValueError(f'block list needs at least {MIN_RELEASE_NAMES:,} names and 100,000 bytes')
    try:
        info = json.loads(data[meta:sig].decode('utf-8'))
        stamp = info['built_at']
        if not re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?Z', stamp):
            raise ValueError
        base, _, fraction = stamp[:-1].partition('.')
        built = datetime.fromisoformat(base).replace(tzinfo=timezone.utc, microsecond=int((fraction + '000000')[:6]))
        if not isinstance(info['sources'], list) or not info['sources'] or not all(
                isinstance(s[field], str) and s[field] for s in info['sources'] for field in ('id', 'version')):
            raise ValueError
    except (ValueError, TypeError, KeyError, RecursionError):
        raise ValueError('invalid block list metadata') from None
    if check_freshness and not timedelta(seconds=-60) <= datetime.now(timezone.utc) - built <= timedelta(hours=48):
        raise ValueError('block list is from the future or older than 48 hours')
    canary = lookup_hash('example.com')
    forbidden = forbidden_hashes()
    previous, found = -1, False
    for value, in struct.iter_unpack('<Q', memoryview(data)[exact:meta]):
        if value <= previous:
            raise ValueError('block list hashes are not strictly increasing')
        if value in forbidden:
            raise ValueError(f'block list includes protected name or bare ending: {forbidden[value]}')
        if value == canary:
            found = True
        previous = value
    step = lookup_hash('example.com', b'ccbl-bloom-hash2')
    for i in range(k):
        bit = ((canary + i * step) & MASK) % bits
        if not found or not data[112 + bit // 8] & (1 << (bit % 8)):
            raise ValueError('block list does not block example.com')
    return count, stamp


def fetch_source(url: str, dest: Path, fixture: Path | None) -> dict:
    dest.parent.mkdir()
    raw = dest.parent / 'download'
    if fixture is None:
        result = subprocess.run(['curl', '--disable', '--silent', '--fail', '--proto', '=https',
                                 '--connect-timeout', '15', '--max-time', '90', '--max-filesize', str(MAX_SOURCE),
                                 '--output', str(raw), '--write-out', '%{http_code}', url],
                                capture_output=True, timeout=95)
        if result.returncode or result.stdout != b'200':
            raise ValueError(f'{dest.parent.name} download failed (HTTP {result.stdout.decode("ascii")}, curl {result.returncode})')
    else:
        if not fixture.is_file():
            raise ValueError('missing fixture list')
        with fixture.open('rb') as f:
            raw.write_bytes(f.read(MAX_SOURCE + 1))
    if not 0 < raw.stat().st_size <= MAX_SOURCE:
        raise ValueError('source list is empty or too large')
    digest = hashlib.sha256()
    retrieved = datetime.now(timezone.utc).isoformat()
    names = set()
    candidates = invalid = 0
    with raw.open('rb') as f, dest.open('xb') as clean:
        for n, line in enumerate(f, 1):
            if n > 1_000_000 or len(line) > 4096 or b'\r' in line.removesuffix(b'\r\n') or b'\0' in line:
                raise ValueError('source exceeds line limits or contains invalid text')
            digest.update(line)
            text = line.strip()
            if not text or text.startswith((b'#', b'!')):
                continue
            candidates += 1
            name = text.lower().removesuffix(b'.').decode('ascii', errors='replace')
            if not valid_name(name):
                invalid += 1
            elif name not in names:
                names.add(name)
                clean.write(name.encode('ascii') + b'\n')
    if invalid * 200 > candidates:
        raise ValueError(f'{dest.parent.name}: {invalid} invalid lines out of {candidates} exceeds 0.5%')
    if len(names) < MIN_NAMES[url]:
        raise ValueError(f'{dest.parent.name}: {len(names)} distinct names; need {MIN_NAMES[url]}')
    return {'url': url if fixture is None else fixture.name, 'sha256': digest.hexdigest(),
            'names': len(names), 'invalid_lines': invalid, 'retrieved_at': retrieved}


def ensure_compiler_jar(work: Path) -> Path:
    jar = ROOT / 'compiler/build/ccbl-compiler.jar'
    if jar.is_file():
        return jar
    built = work / 'ccbl-compiler.jar'
    compiler = os.environ.get('KOTLINC_BIN', 'kotlinc')
    subprocess.run([compiler, str(ROOT / 'compiler/src'), '-include-runtime', '-d', str(built)],
                   check=True, timeout=120, capture_output=True)
    return built


def java_bin() -> str:
    return str(Path(os.environ['JAVA_HOME']) / 'bin/java') if os.environ.get('JAVA_HOME') else 'java'


def cmd_build(args: argparse.Namespace) -> None:
    target = args.out
    if target.parent.is_symlink() or target.is_symlink() or target.with_suffix('.json').is_symlink():
        raise ValueError('output path or parent cannot be a symlink')
    target.parent.mkdir(parents=True, exist_ok=True)
    fixtures = args.fixtures or (None, None)
    with tempfile.TemporaryDirectory(dir=target.parent) as temp:
        work = Path(temp)
        inputs = [work / name / 'domains.txt' for name in ('oisd', 'hagezi')]
        receipts = [fetch_source(url, path, fixture) for url, path, fixture in zip(SOURCES, inputs, fixtures)]
        canary = work / 'canary.txt'
        canary.write_text('example.com\n', encoding='ascii')
        jar = ensure_compiler_jar(work)
        output = work / 'blocklist.ccbl1'
        version = args.version or datetime.now(timezone.utc).date().isoformat()
        subprocess.run([java_bin(), '-Xmx1g', '-jar', str(jar), 'compile',
                        *(str(p) for p in inputs), str(canary), '--out', str(output),
                        '--source-id', 'oisd-nsfw+hagezi-nsfw+cc-canary', '--source-version', version],
                       check=True, timeout=120, capture_output=True)
        data = read_list(output)
        count, built_at = verify_bytes(data, allow_signed=False, check_freshness=True)
        digest = hashlib.sha256(data).hexdigest()
        receipt = work / 'blocklist.json'
        receipt.write_text(json.dumps({'sources': receipts, 'names': count, 'built_at': built_at,
                                       'sha256': digest}, indent=2) + '\n')
        receipt.replace(target.with_suffix('.json'))
        output.replace(target)
        print(f'PASS built {target}: {count} names, {len(data)} bytes, built_at={built_at}, sha256={digest}')


def cmd_rebuild(args: argparse.Namespace) -> None:
    target = args.out
    if target.parent.is_symlink() or target.is_symlink():
        raise ValueError('output path or parent cannot be a symlink')
    if not args.domains.is_file():
        raise ValueError(f'missing domains file: {args.domains}')
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=target.parent) as temp:
        work = Path(temp)
        plain = work / 'domains.txt'
        if args.domains.suffix == '.gz':
            with gzip.open(args.domains, 'rb') as src, plain.open('wb') as dst:
                dst.write(src.read())
        else:
            plain.write_bytes(args.domains.read_bytes())
        jar = ensure_compiler_jar(work)
        output = work / 'blocklist.ccbl1'
        version = args.version or datetime.now(timezone.utc).date().isoformat()
        subprocess.run([java_bin(), '-Xmx1g', '-jar', str(jar), 'compile',
                        str(plain), '--out', str(output),
                        '--source-id', 'oisd-nsfw+hagezi-nsfw+cc-canary', '--source-version', version],
                       check=True, timeout=120, capture_output=True)
        data = read_list(output)
        count, built_at = verify_bytes(data, allow_signed=False, check_freshness=True)
        digest = hashlib.sha256(data).hexdigest()
        output.replace(target)
        print(f'PASS rebuilt {target}: {count} names, {len(data)} bytes, built_at={built_at}, sha256={digest}')


def cmd_verify(args: argparse.Namespace) -> None:
    data = read_list(args.artifact)
    count, built_at = verify_bytes(data, allow_signed=True, check_freshness=False)
    digest = hashlib.sha256(data).hexdigest()
    if args.manifest is not None:
        manifest = json.loads(args.manifest.read_text('utf-8'))
        if manifest.get('sha256', '').lower() != digest:
            raise ValueError('manifest sha256 does not match artifact')
        if manifest.get('size_bytes') != len(data):
            raise ValueError('manifest size_bytes does not match artifact')
        if manifest.get('domain_count') != count:
            raise ValueError('manifest domain_count does not match artifact')
        if manifest.get('built_at') != built_at:
            raise ValueError('manifest built_at does not match artifact')
    if args.receipt is not None:
        receipt = json.loads(args.receipt.read_text('utf-8'))
        if receipt.get('sha256', '').lower() != digest:
            raise ValueError('receipt sha256 does not match artifact')
        if receipt.get('names') != count:
            raise ValueError('receipt names does not match artifact')
        if args.domains is not None:
            gz_bytes = args.domains.read_bytes()
            gz_sha = hashlib.sha256(gz_bytes).hexdigest()
            if receipt.get('domains_gz_sha256', '').lower() != gz_sha:
                raise ValueError('receipt domains_gz_sha256 does not match domains.txt.gz')
            if receipt.get('domains_gz_bytes') != len(gz_bytes):
                raise ValueError('receipt domains_gz_bytes does not match domains.txt.gz')
    if args.pubkey is not None:
        with tempfile.TemporaryDirectory() as temp:
            jar = ensure_compiler_jar(Path(temp))
            result = subprocess.run([java_bin(), '-Xmx1g', '-jar', str(jar), 'verify',
                                     str(args.artifact), '--pubkey', str(args.pubkey),
                                     '--check', 'example.com', '--check', 'google.com'],
                                    text=True, capture_output=True, timeout=120)
            if result.returncode != 0:
                raise ValueError((result.stderr or result.stdout).strip() or 'signature verification failed')
            print(result.stdout.strip())
    print(f'PASS verified {args.artifact}: {count} names, {len(data)} bytes, built_at={built_at}, sha256={digest}')


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)

    p_build = sub.add_parser('build', help='fetch sources, compile ccbl1, and verify the output')
    p_build.add_argument('--out', type=Path, required=True, help='output .ccbl1 file path')
    p_build.add_argument('--version', type=str, help='source version string (default: UTC YYYY-MM-DD)')
    p_build.add_argument('--fixtures', nargs=2, type=Path, metavar=('OISD', 'HAGEZI'),
                         help='offline fixture lists for testing')

    p_rebuild = sub.add_parser('rebuild', help='rebuild an equivalent ccbl1 list from a release domains.txt.gz')
    p_rebuild.add_argument('--domains', type=Path, required=True, help='path to domains.txt.gz (or plain domains.txt)')
    p_rebuild.add_argument('--out', type=Path, required=True, help='output .ccbl1 file path')
    p_rebuild.add_argument('--version', type=str, help='source version string (default: UTC YYYY-MM-DD)')

    p_verify = sub.add_parser('verify', help='verify a compiled ccbl1 release artifact')
    p_verify.add_argument('artifact', type=Path, help='path to blocklist.ccbl1')
    p_verify.add_argument('--manifest', type=Path, help='optional manifest.json to cross-check')
    p_verify.add_argument('--receipt', type=Path, help='optional blocklist.json receipt to cross-check')
    p_verify.add_argument('--domains', type=Path, help='optional domains.txt.gz to cross-check against --receipt')
    p_verify.add_argument('--pubkey', type=str, help='optional 64-hex Ed25519 public key or .public file')

    args = parser.parse_args()
    try:
        if args.command == 'build':
            cmd_build(args)
        elif args.command == 'rebuild':
            cmd_rebuild(args)
        else:
            cmd_verify(args)
    except ValueError as error:
        sys.exit(f'FAIL: {error}')
    except subprocess.SubprocessError as error:
        sys.exit(f'FAIL: compiler or download command failed ({error})')
    except OSError as error:
        sys.exit(f'FAIL: cannot run tools or read files ({error.strerror})')


if __name__ == '__main__':
    main()
