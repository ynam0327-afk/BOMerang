"""Restore selected fixed archives, validate SHA-256, and copy inert data files."""
import argparse, hashlib, json, urllib.request, zipfile
from pathlib import PurePosixPath
from prepare import BASE

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('ids',nargs='+');a=p.parse_args()
 rows={r['id']:r for r in json.loads((BASE/'repositories.json').read_text(encoding='utf-8'))}
 for ident in a.ids:
  r=rows[ident];archive=BASE/'inputs/archives'/f'{ident}-{r["commit"]}.zip';archive.parent.mkdir(parents=True,exist_ok=True)
  if not archive.exists():
   temp=archive.with_suffix('.part')
   with urllib.request.urlopen('https://codeload.github.com/'+r['repository']+'/zip/'+r['commit'],timeout=120) as response,temp.open('xb') as out:
    while chunk:=response.read(1024*1024):out.write(chunk)
   if hashlib.sha256(temp.read_bytes()).hexdigest()!=r['zip_sha256']:raise ValueError('Archive hash mismatch: '+ident)
   temp.rename(archive)
  if hashlib.sha256(archive.read_bytes()).hexdigest()!=r['zip_sha256']:raise ValueError('Archive hash mismatch: '+ident)
  source=BASE/'inputs/sources'/ident
  with zipfile.ZipFile(archive) as z:
   for item in z.infolist():
    if item.is_dir() or ((item.external_attr>>16)&0o170000)==0o120000:continue
    rel=PurePosixPath(*PurePosixPath(item.filename).parts[1:])
    if rel.is_absolute() or '..' in rel.parts or ':' in str(rel) or '\\' in str(rel):raise ValueError('Unsafe archive path')
    dest=source/str(rel);data=z.read(item);dest.parent.mkdir(parents=True,exist_ok=True)
    if dest.exists():
     if dest.read_bytes()!=data:raise ValueError('Existing source differs: '+str(dest))
    else:dest.write_bytes(data)
  print(ident,'verified and restored')

if __name__=='__main__':main()
