"""Regression cases for static Java model inputs; no public registries/build execution."""
import json,os,subprocess,tempfile,unittest
from pathlib import Path
from integrated_parser import analyze
ROOT=Path(__file__).resolve().parent
CLASSES=ROOT/'target/classes'
class JavaLocalInputs(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.root=Path(self.temp.name)
 def write(self,name,text):
  p=self.root/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_text(text);return p
 def run_export(self,p,boundary=None,check=True):
  cmd=['java','-Xlog:disable','-Xlog:all=warning:stderr','-Dbomerang.projectRoot='+str(boundary or self.root),'-cp',str(CLASSES),'com.bomerang.JsonDependencyExporter',str(p)]
  q=subprocess.run(cmd,capture_output=True,text=True,timeout=20)
  if check:self.assertEqual(0,q.returncode,q.stderr)
  return q
 def rows(self,p):return json.loads(self.run_export(p).stdout)
 def parent(self,properties='',management='',extra=''):
  return '<project><groupId>g</groupId><artifactId>parent</artifactId><version>1</version>'+properties+'<dependencyManagement><dependencies>'+management+'</dependencies></dependencyManagement>'+extra+'</project>'
 def child(self,relative='',properties='',version='',extra=''):
  return '<project><parent><groupId>g</groupId><artifactId>parent</artifactId><version>1</version>'+relative+'</parent><artifactId>child</artifactId>'+properties+'<dependencies><dependency><groupId>g</groupId><artifactId>lib</artifactId>'+version+'</dependency></dependencies>'+extra+'</project>'
 def test_parent_management_child_property_override(self):
  self.write('pom.xml',self.parent('<properties><v>1</v></properties>','<dependency><groupId>g</groupId><artifactId>lib</artifactId><version>${v}</version><scope>runtime</scope></dependency>'))
  row=self.rows(self.write('child/pom.xml',self.child(properties='<properties><v>2</v></properties>')))[0]
  self.assertEqual(('2','runtime'),(row['resolved_version'],row['scope']));self.assertEqual('maven_local_parent_model',row['version_evidence']['kind']);self.assertEqual('local_declaration_only',row['graph_resolution_status'])
 def test_relative_path_disabled(self):
  self.write('pom.xml',self.parent('<properties><v>7</v></properties>'))
  self.assertIsNone(self.rows(self.write('child/pom.xml',self.child('<relativePath/>',version='<version>${v}</version>')))[0]['resolved_version'])
 def test_relative_path_parent_gav_must_match(self):
  self.write('pom.xml',self.parent('<properties><v>7</v></properties>').replace('<artifactId>parent','<artifactId>unrelated'))
  self.assertIsNone(self.rows(self.write('child/pom.xml',self.child(version='<version>${v}</version>')))[0]['resolved_version'])
 def test_custom_relative_path_and_composite_properties(self):
  self.write('parents/base.xml',self.parent('<properties><major>2</major><v>${major}.3</v></properties>'))
  row=self.rows(self.write('child/pom.xml',self.child('<relativePath>../parents/base.xml</relativePath>',version='<version>${v}-GA</version>')))[0]
  self.assertEqual('2.3-GA',row['resolved_version'])
 def test_cycle_is_rejected(self):
  self.write('pom.xml',self.parent(extra='<parent><groupId>g</groupId><artifactId>child</artifactId><version>1</version><relativePath>child/pom.xml</relativePath></parent>'))
  p=self.write('child/pom.xml',self.child(extra='<version>1</version>'))
  self.assertNotEqual(0,self.run_export(p,check=False).returncode)
 def test_symlink_parent_outside_analysis_root_not_read(self):
  other=self.root/'outside';other.mkdir();(other/'pom.xml').write_text(self.parent('<properties><v>7</v></properties>'))
  project=self.root/'project';project.mkdir();(project/'pom.xml').symlink_to(other/'pom.xml')
  p=self.write('project/child/pom.xml',self.child(version='<version>${v}</version>'))
  row=json.loads(self.run_export(p,boundary=project).stdout)[0];self.assertIsNone(row['resolved_version'])
 def test_inactive_profile_management_not_imported(self):
  profile='<profiles><profile><id>inactive</id><dependencyManagement><dependencies><dependency><groupId>g</groupId><artifactId>lib</artifactId><version>9</version></dependency></dependencies></dependencyManagement></profile></profiles>'
  p=self.write('pom.xml','<project><dependencies><dependency><groupId>g</groupId><artifactId>lib</artifactId></dependency></dependencies>'+profile+'</project>')
  self.assertIsNone(self.rows(p)[0]['resolved_version'])
 def test_snapshot_policy_unchanged(self):
  self.write('pom.xml',self.parent('<properties><v>2-SNAPSHOT</v></properties>'))
  row=self.rows(self.write('child/pom.xml',self.child(version='<version>${v}</version>')))[0]
  self.assertEqual('unresolved',row['version_status']);self.assertIsNone(row['resolved_version'])
 def test_external_xml_entities_are_rejected(self):
  p=self.write('pom.xml','<!DOCTYPE project [<!ENTITY x SYSTEM "file:///etc/hostname">]><project><artifactId>&x;</artifactId></project>')
  self.assertNotEqual(0,self.run_export(p,check=False).returncode)
 def catalog(self,text):self.write('settings.gradle',"rootProject.name='case'");self.write('gradle/libs.versions.toml',text)
 def test_catalog_reference_bundle_and_kotlin_accessor(self):
  self.catalog('[versions]\nv="2.1"\n[libraries]\na-core={ module="g:a", version.ref="v" }\nb={group="g",name="b",version="3"}\n[bundles]\nall=["a-core","b"]\n')
  rows=self.rows(self.write('sub/build.gradle.kts','dependencies {\n api(libs.bundles.all)\n compileOnly(libs.a.core.get())\n}'))
  self.assertEqual({'g/a@2.1','g/b@3'},{r['purl'].removeprefix('pkg:maven/') for r in rows});a=next(r for r in rows if r['name']=='a');self.assertEqual({'compile','provided'},set(a['scopes']));self.assertFalse(a['version_evidence']['build_selected_version_verified'])
 def test_comments_constraints_and_buildscript_are_not_dependencies(self):
  self.catalog('[libraries]\na="g:a:1"\n')
  p=self.write('build.gradle','/*\n dependencies { api libs.a }\n*/\nbuildscript { dependencies { api libs.a } }\ndependencies {\n constraints { api libs.a }\n // api libs.a\n api libs.a\n}')
  self.assertEqual(1,len(self.rows(p)))
 def test_catalog_duplicates_rejected(self):
  self.catalog('[libraries]\na="g:a:1"\na="g:b:2"\n')
  self.assertNotEqual(0,self.run_export(self.write('build.gradle','dependencies { api libs.a }'),check=False).returncode)
 def test_unsupported_multiline_not_misread_as_alias(self):
  self.catalog('[libraries]\na={\n version="1",\n module="g:a"\n}\n')
  q=self.run_export(self.write('build.gradle','dependencies { api libs.module }'));self.assertEqual([],json.loads(q.stdout));self.assertIn('Unsupported or unknown',q.stderr)
 def test_included_build_does_not_use_outer_catalog(self):
  self.catalog('[libraries]\na="g:a:1"\n');self.write('included/settings.gradle',"rootProject.name='isolated'")
  q=self.run_export(self.write('included/sub/build.gradle','dependencies { api libs.a }'));self.assertEqual([],json.loads(q.stdout));self.assertIn('catalog unavailable',q.stderr)
 def test_custom_build_filename_integration(self):
  self.catalog('[libraries]\na="g:a:1"\n');self.write('module/module.gradle','dependencies { optional libs.a }')
  result=analyze(self.root,CLASSES);self.assertEqual(1,len(result['dependencies']));self.assertTrue(result['dependencies'][0]['optional']);self.assertIn('module/module.gradle',result['files'])

 def test_multiline_script_text_and_custom_scope(self):
  content = "def description = \"\"\"\n dependencies { api 'fake:example:9' }\n\"\"\"\n" + "dependencies { opensamlFiveMain 'g:actual:1' }"
  rows=self.rows(self.write('module.gradle',content))
  self.assertEqual(1,len(rows));self.assertEqual('actual',rows[0]['name']);self.assertEqual('unknown',rows[0]['scope'])

 def test_jvm_diagnostics_do_not_corrupt_json(self):
  from unittest.mock import patch
  self.write('build.gradle',"dependencies { api 'g:library:1' }")
  with patch.dict(os.environ,{'JAVA_TOOL_OPTIONS':'-Xlog:os+container=debug'}):
   result=analyze(self.root,CLASSES)
  self.assertEqual('library',result['dependencies'][0]['name'])
