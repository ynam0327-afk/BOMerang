"""Offline verifier for the privacy-redacted publication, not local byte originals."""
import hashlib,json,re
from pathlib import Path
BASE=Path(__file__).resolve().parents[1]
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def read(p):return json.loads(p.read_text(encoding='utf-8-sig'))
def main():
 publication=read(BASE/'PUBLICATION-MANIFEST.json')
 for r in publication['files']:assert sha(BASE/r['path'])==r['public_sha256'],r['path']
 rows=read(BASE/'repositories.json');assert len(rows)==20 and len({r['id'] for r in rows})==20
 for r in rows:
  assert re.fullmatch('[0-9a-f]{40}',r['commit'])
  assert sha(BASE/r['scope_manifest'])==r['scope_manifest_sha256'],r['id']
  truth=read(BASE/'ground-truth'/(r['id']+'.json'));assert not truth['complete']
 for p in (BASE/'normalized').glob('*/*.json'):
  d=read(p);assert sha(BASE/d['raw_path'])==d['raw_sha256'],str(p)
 for p in (BASE/'raw').glob('*/*/artifact-manifest.json'):
  for r in read(p)['artifacts']:assert sha(BASE/r['path'])==r['sha256'],r['path']
 for line in (BASE/'SHA256SUMS').read_text(encoding='utf-8').splitlines():
  digest,rel=line.split('  ',1);assert sha(BASE/rel)==digest,rel
 assert read(BASE/'commands/full-run-plan.json')['executed'] is False
 print('PASS: 20 fixed inputs, publication hashes, public raw links, partial truth and unexecuted 20-case plan')
if __name__=='__main__':main()
