"""Build a reviewable source archive. No package uploads or provider downloads."""
from hashlib import sha256
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo
import json
import re

ROOT = Path(__file__).resolve().parents[1]
FILES = '''
.github/workflows/ci.yml .gitignore LICENSE README.md CONTRIBUTING.md SECURITY.md
package.json package-lock.json requirements.txt config/tools.example.json config/routes.json
docs/vi.md docs/references.md docs/providers.md scripts/release.py scripts/binscan.mjs
scripts/providers.mjs scripts/BinScanFacts.java scripts/BinScanStrings.java
scripts/benchmark.mjs tests/providers.mjs tests/stability.mjs
tests/core.mjs tests/queue.mjs tests/memory.mjs tests/patterns.mjs
src/android.mjs src/cache.mjs src/detectors.mjs src/dex-strings.mjs src/extras.mjs
src/guidance.mjs src/health.mjs src/learning.mjs src/operations.mjs src/patterns.mjs
src/project.mjs src/registry.mjs src/search-jobs.mjs src/server.mjs src/splits.mjs
src/triage.mjs src/views.mjs src/workflow.mjs
'''.split()


def build():
    version = json.loads((ROOT / 'package.json').read_text(encoding='utf8'))['version']
    if not re.fullmatch(r'\d+\.\d+\.\d+(?:-rc\.\d+)?', version):
        raise ValueError('Unexpected release version')
    folder = f'BinScan-{version}'
    dest = ROOT.parent / (folder + '-source.zip')
    checksum = dest.with_suffix('.zip.sha256')
    if dest.exists() or checksum.exists():
        raise FileExistsError('Move the previous release aside before building')
    files = {}
    for name in sorted(FILES):
        p = ROOT / name
        if p.resolve() != p or not p.is_file() or p.stat().st_size > 2_000_000:
            raise ValueError(name)
        text = p.read_text(encoding='utf8')
        if re.search(r'(?i)[a-z]:[\\/]users[\\/]|-----BEGIN (?:RSA |EC )?PRIVATE KEY-----|_authToken\s*=', text):
            raise ValueError('Review local data in ' + name)
        files[name] = text.encode('utf8')
    with ZipFile(dest, 'x') as archive:
        for name, body in files.items():
            item = ZipInfo(folder + '/' + name)
            item.create_system = 3
            item.external_attr = (0o100755 if name == 'scripts/binscan.mjs' else 0o100644) << 16
            archive.writestr(item, body, compress_type=ZIP_DEFLATED)
    with ZipFile(dest) as archive:
        if archive.testzip() or len(archive.infolist()) != len(FILES):
            raise ValueError('Archive verification failed')
    digest = sha256(dest.read_bytes()).hexdigest()
    with checksum.open('x', encoding='ascii', newline='\n') as out:
        out.write(f'{digest}  {dest.name}\n')
    print(dest, len(files), 'files', digest)


if __name__ == '__main__':
    build()
