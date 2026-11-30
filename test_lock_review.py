"""Independent lock gold and defect regressions from the final review."""
from copy import deepcopy
import json
from pathlib import Path
import sys
import tomllib

import pytest

ROOT = Path(__file__).resolve().parent
sys.path[:0] = [str(ROOT/'python-parser'),str(ROOT/'python-security-integration'),str(ROOT/'ci'),str(ROOT)]
from evaluate_lock_gold import evaluate
from integrated_parser import analyze
from lock_parser import marker_active, parse_lock_project, poetry_content_hash
from python_security_adapter import merge_packages


def write(directory,name,text):
    p=directory/name
    p.parent.mkdir(parents=True,exist_ok=True)
    p.write_text(text,encoding='utf-8')
    return p


def uv(directory,body):
    return write(directory,'uv.lock','version=1\n'+body)


def package(name='demo',version='1.0',extra=''):
    return f'\n[[package]]\nname="{name}"\nversion="{version}"\n'+extra


class NoRegistry:
    def get_available_versions(self,*args,**kwargs):
        pytest.fail('Lock precedence regression: registry queried')
    get_dependencies=get_available_versions


@pytest.mark.parametrize('case_id',['uv-linux311','uv-win312-web-dev','poetry-linux312',
                                    'poetry-win312-dev','pipfile-linux312','pipfile-win312-dev'])
def test_independent_gold(case_id):
    case=next(c for c in evaluate()['cases'] if c['id']==case_id)
    assert case['packages']['f1']==case['identities']['f1']==case['version_match']['rate']==1
    assert case['edges']['f1']==case['marker']['accuracy']==1
    assert not case['conflicts'] and not case['errors']


def test_poetry_dev_is_opt_in_and_group_marker_default_is_unconditional(tmp_path):
    write(tmp_path,'pyproject.toml','[tool.poetry.dependencies]\ndemo="1.0"\n[tool.poetry.group.dev.dependencies]\ntool="2.0"\n')
    lock=write(tmp_path,'poetry.lock','[metadata]\nlock-version="2.1"\n'+
        package(extra='groups=["main","dev"]\nmarkers={dev="sys_platform == \'win32\'"}\n')+
        package('tool','2.0','groups=["dev"]\n'))
    result=parse_lock_project(lock,[tmp_path/'pyproject.toml'],environment={'sys_platform':'linux'})
    assert [n.name for n in result['nodes']]==['demo']
    assert not result['dependency_conflicts']


@pytest.mark.parametrize('reverse',[False,True])
def test_verified_lock_provenance_beats_registry_estimate_in_either_order(reverse):
    common={'purl':'pkg:pypi/demo@1.0','name':'demo','ecosystem':'pypi','resolved_version':'1.0','dependencies':[],
            'source_files':[],'scope':'runtime','depth':1}
    locked=dict(common,version_status='confirmed',lock_validation_status='compatible',
                version_evidence={'kind':'lock_file','source_file':'uv.lock'},active_in_graph=True)
    estimated=dict(common,version_status='estimated',version_evidence={'kind':'registry_latest_in_range'},
                   selection_policy='latest_in_range')
    rows=[locked,estimated] if not reverse else [estimated,locked]
    result=merge_packages(deepcopy(rows))[0]
    assert result['version_status']=='confirmed'
    assert result['version_evidence']['kind']=='lock_file'
    assert result.get('selection_policy') is None


def test_mutually_incompatible_declarations_not_two_active_versions(tmp_path):
    uv(tmp_path,package()+package(version='2.0'))
    write(tmp_path,'pyproject.toml','[project]\ndependencies=["demo<2","demo>=2"]\n')
    result=analyze(tmp_path,ROOT/'target/classes',pypi_client=NoRegistry())
    assert not result['dependencies']
    assert any(c['reason']=='incompatible_active_lock_identities' for c in result['dependency_conflicts'])
    assert all(d['version_status']=='unresolved' for d in result['declarations'])
    assert {d['lock_candidate_version'] for d in result['declarations']}=={'1.0','2.0'}


def test_unknown_constraint_marker_does_not_silently_disappear(tmp_path):
    lock=uv(tmp_path,package())
    req=write(tmp_path,'requirements.txt','demo>=1\n-c constraints.txt\n')
    write(tmp_path,'constraints.txt','demo<1; sys_platform == "linux"\n')
    result=parse_lock_project(lock,[req],environment={})
    assert not result['nodes']
    assert result['dependency_conflicts'][0]['reason']=='unknown_constraint_marker'


def test_invalid_requirements_in_locked_project_are_diagnostic(tmp_path):
    lock=uv(tmp_path,package())
    req=write(tmp_path,'requirements.txt','demo\ninvalid ??? declaration\n')
    result=parse_lock_project(lock,[req])
    assert not result['nodes']
    assert any(e['category']=='invalid_requirement' for e in result['declaration_errors'])


def test_inactive_malformed_dependencies_are_still_diagnostic(tmp_path):
    lock=uv(tmp_path,package(extra='resolution-markers=["sys_platform == \'win32\'"]\ndependencies=12\n'))
    result=parse_lock_project(lock,environment={'sys_platform':'linux'})
    assert result['declaration_errors']
    assert result['lock_documents'][0]['validation_status']=='invalid'


def test_marker_variable_names_inside_literals_are_not_environment_lookups():
    assert marker_active('sys_platform != "python_version"',{'sys_platform':'linux'}) is True
    assert marker_active('sys_platform == "linux"',{}) is None
    assert marker_active('*',{}) is True


@pytest.mark.parametrize('table',['manifest','extras'])
def test_malformed_top_level_tables_do_not_crash(tmp_path,table):
    lock=uv(tmp_path,f'{table}=[]\n'+package())
    result=parse_lock_project(lock)
    assert result['lock_documents'][0]['validation_status']=='invalid'


def test_conflict_does_not_leak_into_an_independent_project(tmp_path):
    for name,spec in [('one','==2'),('two','==1.0')]:
        directory=tmp_path/name
        uv(directory,package())
        write(directory,'pyproject.toml',f'[project]\ndependencies=["demo{spec}"]\n')
    result=analyze(tmp_path,ROOT/'target/classes',pypi_client=NoRegistry())
    assert len(result['dependencies'])==1
    assert not result['dependencies'][0]['dependency_conflicts']


def test_pipfile_index_resolution_and_inactive_risk_guard(tmp_path):
    from integrated_security import pipeline
    lock=write(tmp_path,'Pipfile.lock',json.dumps({'_meta':{'pipfile-spec':6,'sources':[
        {'name':'pypi','url':'https://pypi.org/simple/'},{'name':'private','url':'https://private.example/simple'}]},
        'default':{'public':{'version':'==1.0','index':'pypi'},'private':{'version':'==1.0','index':'private'},
                   'inactive':{'version':'==1.0','markers':'sys_platform == "win32"'}}}))
    result=parse_lock_project(lock,environment={'sys_platform':'linux'})
    from dataclasses import asdict
    calls=[]
    class Client:
        def osv(self,eco,name,version):
            calls.append(name)
            return []
    scanned,*_=pipeline([asdict(n) for n in result['lock_packages']],Client())
    assert calls==['public']
    assert {r['package']['name']:r['lookup_status'] for r in scanned['results']}=={
        'public':'no_known_vulnerabilities','private':'skipped','inactive':'skipped'}


def test_pipfile_declared_python_range_is_checked(tmp_path):
    lock=write(tmp_path,'Pipfile.lock',json.dumps({'_meta':{'pipfile-spec':6},'default':{'demo':{'version':'==1.0'}}}))
    decl=write(tmp_path,'Pipfile','[packages]\ndemo="*"\n[requires]\npython_version="3.12"\n')
    result=parse_lock_project(lock,[decl],environment={'python_full_version':'3.11.0'})
    assert not result['nodes']


def test_poetry_historical_content_hash_does_not_false_stale(tmp_path):
    project=write(tmp_path,'pyproject.toml','[project]\ndependencies=["demo"]\n[dependency-groups]\ndev=["tool"]\n')
    digest=poetry_content_hash(tomllib.loads(project.read_text()),include_dependency_groups=False)
    lock=write(tmp_path,'poetry.lock','# This file is automatically @generated by Poetry 2.2.1 and should not be changed by hand.\n'+
        f'[metadata]\nlock-version="2.1"\ncontent-hash="{digest}"\n'+package())
    result=parse_lock_project(lock,[project])
    assert result['lock_documents'][0]['freshness_status']=='hash_verified'
    assert [n.name for n in result['nodes']]==['demo']


def test_poetry_named_source_constraint_and_normalized_extra(tmp_path):
    project=write(tmp_path,'pyproject.toml','[project]\ndependencies=["demo[SOCKS]"]\n')
    lock=write(tmp_path,'poetry.lock','[metadata]\nlock-version="2.1"\n'+
        package(extra='[package.dependencies]\nleaf={version="1.0",source="private",optional=true}\n[package.extras]\nsocks=["leaf (>=1.0)"]\n')+
        package('leaf',extra='[package.source]\ntype="legacy"\nurl="https://private.example/simple"\nreference="private"\n'))
    result=parse_lock_project(lock,[project])
    assert {n.name for n in result['nodes']}=={'demo','leaf'}
    assert len(result['nodes'][0].dependencies)==1


@pytest.mark.parametrize('value',['extras={web=12}','manifest={members=[[]]}'])
def test_malformed_top_level_members_are_diagnostic(tmp_path,value):
    result=parse_lock_project(uv(tmp_path,value+'\n'+package()))
    assert result['lock_documents'][0]['validation_status']=='invalid'


def test_overlapping_same_identity_records_never_duplicate_active_nodes(tmp_path):
    lock=uv(tmp_path,package(extra='resolution-markers=["sys_platform == \'linux\'"]\n')+
                       package(extra='resolution-markers=["python_version >= \'3.10\'"]\n'))
    result=parse_lock_project(lock,environment={'sys_platform':'linux','python_version':'3.12'})
    assert not result['nodes']
    assert len(result['lock_packages'])==2
    assert result['dependency_conflicts'][0]['reason']=='overlapping_lock_records'


def test_optional_condition_and_sbom_scope_are_preserved(tmp_path):
    from dataclasses import asdict
    from cyclonedx_converter import convert_to_cyclonedx
    lock=write(tmp_path,'poetry.lock','[metadata]\nlock-version="2.1"\n[extras]\nweb=["demo"]\n'+
        package(extra='optional=true\n'))
    result=parse_lock_project(lock,extras=['web'])
    node=result['nodes'][0]
    assert node.optional is True and node.lock_record['optional'] is True
    assert node.scope=='optional:web'
    bom=convert_to_cyclonedx({'dependencies':[asdict(node)]})
    assert bom['components'][0]['scope']=='optional'
