import unittest
from compare import canonical, normalize, score

class EvaluationGuards(unittest.TestCase):
 def test_names_do_not_merge_ecosystems(self):
  self.assertEqual(canonical('pypi','Foo_.BAR'),'foo-bar')
  self.assertEqual(canonical('maven','Artifact','Group'),'Group:Artifact')
 def test_partial_truth_cannot_claim_accuracy(self):
  self.assertEqual(score({'packages':[]},[])['status'],'N/A')
 def test_empty_denominators_and_inferred_claim(self):
  t={'complete':True,'independent':True,'scope_approved':True,'packages':[]}
  self.assertIsNone(score(t,[])['precision']);self.assertIsNone(score(t,[])['f1'])
  row={'ecosystem':'pypi','normalized_name':'a','resolved_version':'1','version_status':'confirmed'}
  t['packages']=[row];out=score(t,[{**row,'version_status':'inferred'}])
  self.assertEqual((out['tp'],out['fp'],out['fn']),(0,1,1))
 def test_unresolved_and_inactive_are_retained(self):
  raw={'dependencies':[],'lock_packages':[{'name':'A','ecosystem':'pypi','resolved_version':None,'activation_status':'inactive'}]}
  r=normalize(raw,'bomerang')[0]
  self.assertIsNone(r['resolved_version']);self.assertEqual(r['activation_status'],'inactive')

if __name__=='__main__':unittest.main()
