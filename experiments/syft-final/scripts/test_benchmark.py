"""Harness unit checks use temporary synthetic inputs, never benchmark results."""
import hashlib,json,os,sys,tempfile,unittest,zipfile
from pathlib import Path
from unittest.mock import patch
import benchmark as b

class HarnessChecks(unittest.TestCase):
 def test_input_hash_and_scope(self):
  with tempfile.TemporaryDirectory() as td:
   base=Path(td);archive=base/'inputs/archives/T01-abc.zip';archive.parent.mkdir(parents=True)
   with zipfile.ZipFile(archive,'w') as z:z.writestr('repo/requirements.txt','idna==3.10\n');z.writestr('repo/tests/fixture.txt','excluded')
   digest=hashlib.sha256(b'idna==3.10\n').hexdigest()
   scope={'included_files':['requirements.txt'],'included_manifests':[{'path':'requirements.txt','sha256':digest}]}
   (base/'scope.json').write_text(json.dumps(scope),encoding='utf-8')
   row={'id':'T01','commit':'abc','zip_sha256':b.sha(archive),'scope_manifest':'scope.json','scope_manifest_sha256':b.sha(base/'scope.json')}
   with patch.object(b,'BASE',base):seal=b.materialize(row,scope,base/'scoped')
   self.assertTrue(b.input_valid(base/'scoped',seal));self.assertFalse((base/'scoped/tests').exists())
   (base/'scoped/requirements.txt').write_text('tampered',encoding='utf-8')
   self.assertFalse(b.input_valid(base/'scoped',seal))
   with patch.object(b,'BASE',base):
    row['zip_sha256']='0'*64
    with self.assertRaises(ValueError):b.materialize(row,scope,base/'other')
 def test_resume_verifies_success_and_preserves_attempt(self):
  with tempfile.TemporaryDirectory() as td:
   p=Path(td);(p/'out').write_bytes(b'original')
   b.put(p/'result.json',{'status':'success','artifacts':[{'path':'out','sha256':b.sha(p/'out')}]})
   self.assertTrue(b.reusable(p));(p/'out').write_bytes(b'changed');self.assertFalse(b.reusable(p))
   with self.assertRaises(FileExistsError):b.put(p/'result.json',{})
 def test_failed_process_and_timeout_are_recorded(self):
  with tempfile.TemporaryDirectory() as td:
   p=Path(td);env=os.environ.copy();env.update({k:'' for k in ['PYTHONPATH','PYTHONIOENCODING','PYTHONDONTWRITEBYTECODE','SYFT_CHECK_FOR_APP_UPDATE','GRYPE_DB_AUTO_UPDATE']})
   fail=b.process(p,'fail',[sys.executable,'-c','raise SystemExit(7)'],env,5)
   self.assertEqual(fail['exit_code'],7)
   timeout=b.process(p,'timeout',[sys.executable,'-c','import time;time.sleep(20)'],env,.1)
   self.assertEqual(timeout['error'],'timeout');self.assertTrue((p/'timeout.command.json').exists())
 def test_layers_and_ecosystems_stay_separate(self):
  rows=[{'ecosystem':'pypi','layer':'graph','normalized_name':'a','resolved_version':None},
        {'ecosystem':'pypi','layer':'lock_observation','normalized_name':'b','resolved_version':'1'},
        {'ecosystem':'maven','layer':'graph','normalized_name':'g:a','resolved_version':'1'}]
  output=b.differences(rows,[])
  py=next(x for x in output if x['ecosystem']=='pypi' and x['dimension']=='name' and x['bomerang_layer']=='graph')
  self.assertEqual(py['bomerang_only'],[('pypi','a')])
 def test_run_names_cannot_escape(self):
  for name in ['..','a/b','a\\b','']:
   with self.assertRaises(ValueError):b.valid_name(name)

if __name__=='__main__':unittest.main()
