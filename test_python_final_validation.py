"""Post-fix contract tests; the original 37 defect-reproduction tests stay intact."""
from dataclasses import asdict
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest
from packaging.markers import default_environment
from packaging.requirements import Requirement

ROOT = Path(__file__).resolve().parent
sys.path[:0] = [str(ROOT), str(ROOT/'python-parser'), str(ROOT/'python-security-integration')]
from integrated_parser import analyze
from python_parser import PythonParser, UnsupportedPythonOptionsError
from python_security_adapter import parse_python_file
from lock_parser import parse_lock_project
from pypi_client import PyPIClient
from cyclonedx_converter import convert_to_cyclonedx
from validate_cyclonedx import validate_document
from integrated_security import pipeline


class NoRegistry:
    def get_available_versions(self, *args, **kwargs):
        pytest.fail('Unexpected registry access')
    get_dependencies = get_available_versions


class FixedMetadata:
    def get_available_versions(self, *args, **kwargs):
        return ['1.0', '2.0']
    def get_dependencies(self, *args, **kwargs):
        return []


def write(root, name, text):
    p = root/name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding='utf-8')
    return p


def pylock(name='common', version='1.0', marker=None):
    return ('lock-version="1.0"\ncreated-by="fixed-test"\n[[packages]]\nname='+json.dumps(name)+
            '\nversion='+json.dumps(version)+'\n'+('marker='+json.dumps(marker)+'\n' if marker else '')+
            'index="https://pypi.org/simple/"\nwheels=[{url="https://example.invalid/common-1.0-py3-none-any.whl",hashes={sha256="'+'0'*64+'"}}]\n')


def pipfile(name='common', version='1.0', marker=None):
    spec = {'version':'=='+version, 'index':'pypi'}
    if marker:
        spec['markers'] = marker
    return json.dumps({'_meta':{'pipfile-spec':6,'sources':[{'name':'pypi','url':'https://pypi.org/simple','verify_ssl':True}]},
                       'default':{name:spec}, 'develop':{}})


def graph(root, **kwargs):
    return analyze(root, ROOT/'target/classes', pypi_client=NoRegistry(), **kwargs)


@pytest.mark.parametrize('name,content',[
    ('uv.lock','version=1\n[[package]]\nname="common"\nversion="1.0"\n'),
    ('poetry.lock','[metadata]\nlock-version="2.1"\n[[package]]\nname="common"\nversion="1.0"\ngroups=["main"]\n'),
    ('Pipfile.lock',pipfile()), ('pylock.toml',pylock())])
def test_single_lock_unchanged(tmp_path, name, content):
    write(tmp_path,name,content)
    result = graph(tmp_path)
    assert len(result['lock_documents']) == len(result['lock_packages']) == len(result['dependencies']) == 1
    assert result['dependencies'][0]['resolved_version'] == '1.0'
    assert result['dependencies'][0]['active_in_graph'] is True
    assert not result['declaration_errors']


def test_equal_purls_keep_independent_documents_and_conditions(tmp_path):
    write(tmp_path,'Pipfile.lock',pipfile(marker='sys_platform == "win32"'))
    write(tmp_path,'pylock.toml',pylock(marker='sys_platform == "linux"'))
    result = graph(tmp_path)
    assert len(result['lock_documents']) == len(result['lock_packages']) == 2
    assert len({r['purl'] for r in result['lock_packages']}) == 1
    assert {Path(r['source_file']).name for r in result['lock_packages']} == {'Pipfile.lock','pylock.toml'}
    assert {r['markers'][0] for r in result['lock_packages']} == {'sys_platform == "win32"','sys_platform == "linux"'}
    assert all(not r['active_in_graph'] and r['activation_status']=='unknown' and
               r['lock_validation_status']=='conflict' for r in result['lock_packages'])
    assert all(r['active_package_count']==0 and r['validation_status']=='conflict' for r in result['lock_documents'])
    assert not result['dependencies']
    assert sum(r['category']=='multiple_lock_files' for r in result['declaration_errors']) == 1


def test_records_preserve_versions_groups_sources_and_raw_fields(tmp_path):
    first=write(tmp_path,'Pipfile.lock',pipfile(version='1.0'))
    second=write(tmp_path,'pylock.toml',pylock(version='2.0'))
    individual = {str(p): parse_lock_project(p)['lock_packages'] for p in [first,second]}
    result = graph(tmp_path)
    for row in result['lock_packages']:
        original=asdict(individual[row['source_file']][0])
        for key in ['name','resolved_version','purl','source_file','source_files','version_evidence',
                    'lock_record','lock_source','scopes','markers','extras']:
            assert row[key] == original[key]


@pytest.mark.parametrize('bad_name,bad_content',[('pylock.toml','[broken'),('poetry.lock','[broken'),('Pipfile.lock','{broken')])
def test_malformed_neighbor_is_reported_and_graph_blocked(tmp_path,bad_name,bad_content):
    write(tmp_path,'uv.lock','version=1\n[[package]]\nname="good"\nversion="1.0"\n')
    write(tmp_path,bad_name,bad_content)
    result=graph(tmp_path)
    assert len(result['lock_documents'])==2
    assert {r['name'] for r in result['lock_packages']}=={'good'}
    assert not result['dependencies']
    bad=next(r for r in result['lock_documents'] if r['format']==bad_name)
    assert bad['pre_conflict_validation_status']=='invalid' and bad['errors']
    assert any(r['category']=='multiple_lock_files' for r in result['declaration_errors'])


def test_nested_projects_remain_independent_and_security_cdx_only_use_active_graph(tmp_path):
    write(tmp_path,'conflict/Pipfile.lock',pipfile('blocked'))
    write(tmp_path,'conflict/pylock.toml',pylock('blocked'))
    write(tmp_path,'healthy/uv.lock','version=1\n[[package]]\nname="allowed"\nversion="1.0"\n')
    result=graph(tmp_path)
    assert [r['name'] for r in result['dependencies']]==['allowed']
    assert len(result['lock_packages'])==3
    bom=convert_to_cyclonedx(result)
    validation=validate_document(bom)
    assert validation['schema_valid'] and validation['local_integrity_valid']
    assert {c['name'] for c in bom['components']}=={'allowed'}
    class SecurityClient:
        def __init__(self): self.called=[]
        def osv(self,ecosystem,name,version): self.called.append(name); return []
    client=SecurityClient()
    scanned,_,_,_=pipeline(result['dependencies'],client)
    assert client.called==['allowed']
    # Defense in depth: even a caller passing observation inventory must skip conflicts.
    client=SecurityClient()
    # normalize accepts one active package per PURL, not source-specific
    # duplicate observations. It must reject this misuse instead of merging it.
    with pytest.raises(ValueError,match='Package input mismatch'):
        pipeline(result['lock_packages'],client)
    assert client.called==['allowed']
    from week7_scan import scan
    scanned=scan(result['lock_packages'],client)
    assert all(r['lookup_status']=='skipped' for r in scanned['results'] if r['package']['name']=='blocked')


@pytest.mark.parametrize('name',['Pipfile.lock','pylock.toml'])
def test_lower_api_explicit_lock_selection_remains_available(tmp_path,name):
    write(tmp_path,'Pipfile.lock',pipfile())
    write(tmp_path,'pylock.toml',pylock())
    parser=PythonParser(NoRegistry())
    assert len(parser.parse(tmp_path/name))==1
    assert [r['format'] for r in parser.lock_metadata['lock_documents']]==[name]


def test_parser_discovery_retains_all_locks_and_declaration_contexts(tmp_path):
    source=write(tmp_path,'pyproject.toml','[project]\ndependencies=["common>=1"]\n')
    write(tmp_path,'Pipfile.lock',pipfile())
    write(tmp_path,'pylock.toml',pylock())
    parser=PythonParser(NoRegistry())
    assert parser.parse(source)==[]
    meta=parser.lock_metadata
    assert len(meta['lock_packages'])==len(meta['lock_documents'])==2
    assert len(meta['declarations'])==2
    assert len({r['declaration_id'] for r in meta['declarations']})==2
    assert all(r['resolved_version'] is None and r['active_in_graph'] is False for r in meta['declarations'])


@pytest.mark.parametrize('entry',['integrated','adapter','parser'])
@pytest.mark.parametrize('options',[
    {'environment':{'python_version':'3.8'}}, {'environment':{'sys_platform':'linux'}},
    {'environment':{'sys_platform':'win32'}}, {'environment':{}},
    {'extras':['web']}, {'groups':[]}, {'groups':['dev']}])
def test_nonlock_explicit_selection_is_rejected_before_registry(tmp_path,entry,options):
    source=write(tmp_path,'requirements.txt','-r child.txt\n-c constraints.txt\n')
    write(tmp_path,'child.txt','common>=1; python_version < "3.9"\n')
    write(tmp_path,'constraints.txt','common==1.0\n')
    with pytest.raises(UnsupportedPythonOptionsError,match='unsupported_non_lock_options'):
        if entry=='integrated':
            mapped={'python_'+key if key in {'environment','extras','groups'} else key:value for key,value in options.items()}
            graph(tmp_path,**mapped)
        elif entry=='adapter':
            parse_python_file(source,NoRegistry(),**options)
        else:
            PythonParser(NoRegistry(),**options).parse(source)


def test_nonlock_pyproject_explicit_selection_is_rejected(tmp_path):
    write(tmp_path,'pyproject.toml','[project]\ndependencies=["common==1.0"]\n')
    with pytest.raises(UnsupportedPythonOptionsError):
        graph(tmp_path,python_environment={'python_version':'3.8'})


def test_mixed_unlocked_project_prevents_target_result(tmp_path):
    write(tmp_path,'locked/uv.lock','version=1\n[[package]]\nname="locked"\nversion="1.0"\n')
    write(tmp_path,'unlocked/requirements.txt','common>=1\n')
    with pytest.raises(UnsupportedPythonOptionsError):
        graph(tmp_path,python_environment={'sys_platform':'linux'})


def test_excluded_unlocked_project_does_not_block_lock_target(tmp_path):
    write(tmp_path,'locked/uv.lock','version=1\n[[package]]\nname="locked"\nversion="1.0"\n')
    write(tmp_path,'unlocked/requirements.txt','common>=1\n')
    result=graph(tmp_path,python_environment={'sys_platform':'linux'},exclude_dirs=['unlocked'])
    assert {r['name'] for r in result['dependencies']}=={'locked'}
    assert result['python_marker_environment']=={'sys_platform':'linux'}


def test_cli_rejects_target_without_emitting_mislabelled_json(tmp_path):
    write(tmp_path,'requirements.txt','common==1.0\n')
    env_file=write(tmp_path,'environment.json','{"sys_platform":"linux"}')
    p=subprocess.run([sys.executable,'-B',str(ROOT/'integrated_parser.py'),str(tmp_path),
                      '--python-marker-environment',str(env_file)],capture_output=True,text=True,
                     env=dict(os.environ,PYTHONPATH=os.pathsep.join([str(ROOT/'python-parser'),str(ROOT/'python-security-integration')]),PYTHONUTF8='1'))
    assert p.returncode==2 and not p.stdout
    assert 'unsupported_non_lock_options' in p.stderr and 'Traceback' not in p.stderr


def test_native_direct_reference_constraint_transitive_and_metadata_agree(tmp_path,monkeypatch):
    host=default_environment()
    req=write(tmp_path,'requirements.txt','-r child.txt\n-c constraints.txt\n')
    write(tmp_path,'child.txt','root==1.0; python_version >= "3"\nlinux-only==1.0; sys_platform == "linux"\nwin-only==1.0; sys_platform == "win32"\n')
    write(tmp_path,'constraints.txt','leaf==1.0; python_version >= "3"\n')
    client=PyPIClient()
    monkeypatch.setattr(client,'get_available_versions',lambda *args: ['1.0'])
    monkeypatch.setattr(client,'get_release_metadata',lambda name,version:{'info':{'requires_dist':[
        'leaf>=1; python_version >= "3"','inactive-leaf; python_version < "3"',
        'linux-child==1.0; sys_platform == "linux"','win-child==1.0; sys_platform == "win32"'] if name=='root' else []}})
    result=analyze(tmp_path,ROOT/'target/classes',pypi_client=client)
    names={r['name'] for r in result['dependencies']}
    assert {'root','leaf'}<=names and 'inactive-leaf' not in names
    assert ('linux-only' in names)==(host['sys_platform']=='linux')
    assert ('linux-child' in names)==(host['sys_platform']=='linux')
    assert ('win-only' in names)==(host['sys_platform']=='win32')
    assert ('win-child' in names)==(host['sys_platform']=='win32')
    assert result['python_marker_environment']==host
    assert next(r for r in result['dependencies'] if r['name']=='leaf')['resolved_version']=='1.0'


def test_native_pyproject_default_extra_group_contract_is_preserved(tmp_path):
    write(tmp_path,'pyproject.toml','[tool.poetry.dependencies]\nbase="1.0"\n[tool.poetry.group.dev.dependencies]\ndev-leaf="1.0"\n[project.optional-dependencies]\nweb=["extra-leaf==1.0"]\n')
    result=analyze(tmp_path,ROOT/'target/classes',pypi_client=FixedMetadata())
    assert {r['name'] for r in result['dependencies']}=={'base','dev-leaf'}
    assert next(d for d in result['declarations'] if d['name']=='extra-leaf')['active_in_graph'] is False


@pytest.mark.parametrize('platform,expected',[('linux',{'linux-leaf'}),('win32',{'win-leaf'}),(None,set())])
def test_lock_target_and_partial_environment_still_work(tmp_path,platform,expected):
    write(tmp_path,'uv.lock','version=1\n[[package]]\nname="linux-leaf"\nversion="1.0"\nresolution-markers=["sys_platform == \'linux\'"]\n[[package]]\nname="win-leaf"\nversion="1.0"\nresolution-markers=["sys_platform == \'win32\'"]\n')
    env={'sys_platform':platform} if platform else {}
    result=graph(tmp_path,python_environment=env)
    assert {r['name'] for r in result['dependencies']}==expected
    assert result['python_marker_environment']==env
    assert len(result['lock_packages'])==2
    if platform is None:
        assert all(r['activation_status']=='unknown' for r in result['lock_packages'])


def test_confirmed_estimated_unresolved_policy_is_unchanged(tmp_path):
    write(tmp_path,'requirements.txt','confirmed==1.0\nestimated>=1\nmissing>=9\n')
    result=analyze(tmp_path,ROOT/'target/classes',pypi_client=FixedMetadata())
    assert {r['name']:r['version_status'] for r in result['dependencies']}=={
        'confirmed':'confirmed','estimated':'estimated','missing':'unresolved'}
    assert next(r for r in result['dependencies'] if r['name']=='missing')['resolved_version'] is None


def test_setup_only_remains_unsupported_and_unexecuted(tmp_path):
    write(tmp_path,'setup.py','raise AssertionError("must never execute")\n')
    result=graph(tmp_path)
    assert result['files']==result['dependencies']==result['declarations']==[]
    assert not PythonParser(NoRegistry()).supports('setup.py')
