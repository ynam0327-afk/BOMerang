"""PEP 751 static analysis: hand gold, real pip output, and offline regressions."""
from dataclasses import asdict
import hashlib
import json
from pathlib import Path
import sys

import pytest

ROOT=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT/'python-parser'),str(ROOT/'python-security-integration'),str(ROOT/'ci'),str(ROOT)]
from evaluate_pylock_gold import evaluate
from integrated_parser import analyze
from lock_parser import is_pylock, parse_lock_project
from python_parser import PythonParser
from cyclonedx_converter import convert_to_cyclonedx
from validate_cyclonedx import validate_document

HEADER='lock-version="1.0"\ncreated-by="manual-static-test"\n'
ARTIFACT='wheels=[{url="https://example.invalid/demo-1.0-py3-none-any.whl",hashes={sha256="'+'0'*64+'"}}]\n'
PUBLIC='index="https://pypi.org/simple/"\n'+ARTIFACT


class NoRegistry:
    def get_available_versions(self,*args,**kwargs):
        pytest.fail('pylock static parsing contacted a registry')
    get_dependencies=get_available_versions


def write(directory,name,text):
    p=directory/name
    p.parent.mkdir(parents=True,exist_ok=True)
    p.write_text(text,encoding='utf-8')
    return p


def package(name='demo',version='1.0',conditions='',source=PUBLIC):
    return '\n[[packages]]\nname='+json.dumps(name)+'\n'+(
        'version='+json.dumps(version)+'\n' if version is not None else '')+conditions+source


def lock(tmp,body='',header=HEADER,name='pylock.toml'):
    return write(tmp,name,header+body)


@pytest.mark.parametrize('case_id',['default-linux311','default-win312','web-speed-linux312','speed-linux312',
                                  'dev-only-linux312','explicit-no-groups','unknown-os','unsupported-os'])
def test_manual_gold(case_id):
    case=next(c for c in evaluate()['cases'] if c['id']==case_id)
    assert case['packages']['f1']==case['identities']['f1']==case['edges']['f1']==1
    assert case['marker_correct']==case['marker_total']
    assert case['unknown_correct']==case['unknown_total']
    assert case['version_correct']==case['version_total']
    assert case['unresolved_correct']==case['unresolved_total']
    assert not case['errors'] and not case['conflicts']


@pytest.mark.parametrize('name,expected',[
    ('pylock.toml',True),('pylock.production.toml',True),('pylock.TEST_NAME.toml',True),
    ('sub/pylock.test.toml',True),('pylock..toml',False),('pylock.a.b.toml',False),
    ('Pylock.toml',False),('pylock.TOML',False),('pylockprod.toml',False),('pdm.lock',False)])
def test_file_name_specification(name,expected):
    assert is_pylock(name) is expected
    assert PythonParser(NoRegistry()).supports(name) is expected


def test_named_discovery_and_flat_inventory_with_declarations(tmp_path):
    lock(tmp_path,package('Demo_Pkg')+package('leaf','2.0'),name='pylock.production.toml')
    write(tmp_path,'pyproject.toml','[project]\ndependencies=["demo-pkg>=1"]\n')
    result=analyze(tmp_path,ROOT/'target/classes',pypi_client=NoRegistry())
    assert set(result['files'])=={'pylock.production.toml','pyproject.toml'}
    rows={r['name']:r for r in result['dependencies']}
    assert set(rows)=={'demo-pkg','leaf'}
    assert rows['demo-pkg']['purl']=='pkg:pypi/demo-pkg@1.0'
    assert rows['demo-pkg']['version_evidence']['format']=='pylock'
    assert all(r['dependencies']==[] for r in rows.values())
    assert rows['leaf']['dependency_kind']=='unknown'


@pytest.mark.parametrize('version',['2.0','0.9','unknown',1.0])
def test_invalid_major_or_lock_version_type(tmp_path,version):
    path=lock(tmp_path,package(),header='lock-version='+json.dumps(version)+'\ncreated-by="test"\n')
    result=parse_lock_project(path)
    assert not result['nodes']
    assert result['lock_documents'][0]['validation_status']=='invalid'
    assert 'lock-version' in result['declaration_errors'][0]['message']


def test_unknown_minor_retains_inventory_without_activation(tmp_path):
    path=lock(tmp_path,package(),header=HEADER.replace('1.0','1.1')+'future-key=true\n')
    result=parse_lock_project(path)
    assert not result['nodes'] and len(result['lock_packages'])==1
    assert result['lock_packages'][0].activation_status=='unknown'
    doc=result['lock_documents'][0]
    assert doc['version_support']=='unverified_minor'
    assert {w['category'] for w in doc['warnings']}=={'unsupported_pylock_minor','unknown_pylock_key'}


@pytest.mark.parametrize('header',['[broken','lock-version="1.0"\n','lock-version="1.0"\ncreated-by="test"\npackages="bad"\n',
                                  HEADER+'environments="linux"\n',HEADER+'extras="web"\n',HEADER+'default-groups=["dev","DEV"]\n'])
def test_malformed_headers(tmp_path,header):
    result=parse_lock_project(lock(tmp_path,header=header))
    assert result['declaration_errors'] and not result['nodes']


def test_empty_valid_lock_and_empty_environment_list(tmp_path):
    empty=parse_lock_project(lock(tmp_path,header=HEADER+'packages=[]\n'))
    assert not empty['declaration_errors'] and not empty['nodes']
    result=parse_lock_project(lock(tmp_path,package(),header=HEADER+'environments=[]\n'))
    assert not result['nodes']
    assert result['lock_documents'][0]['target_environment_status']=='incompatible'


def test_single_environment_lock(tmp_path):
    path=lock(tmp_path,package(),header=HEADER+'environments=["sys_platform == \'linux\'"]\nrequires-python=">=3.12"\n')
    assert len(parse_lock_project(path,environment={'sys_platform':'linux','python_full_version':'3.12.0'})['nodes'])==1
    result=parse_lock_project(path,environment={'sys_platform':'win32','python_full_version':'3.12.0'})
    assert not result['nodes'] and result['lock_packages'][0].activation_status=='inactive'


@pytest.mark.parametrize('source',[
    'directory={path="does-not-exist",editable=true}\n',
    'vcs={type="git",url="https://example.invalid/repo",commit-id="abcdef",requested-revision="main"}\n',
    ARTIFACT])
def test_missing_package_version_is_never_inferred(tmp_path,source):
    result=parse_lock_project(lock(tmp_path,package(version=None,source=source)))
    assert len(result['nodes'])==1
    node=result['nodes'][0]
    assert node.resolved_version is None and node.version_status=='unresolved'
    assert '@abcdef' not in node.purl and '@1.0' not in node.purl


@pytest.mark.parametrize('source',[
    'directory={path="local"}\n',
    'vcs={type="git",url="https://example.invalid/repo",commit-id="abcdef"}\n'])
def test_source_tree_must_not_assert_stable_version(tmp_path,source):
    result=parse_lock_project(lock(tmp_path,package(source=source)))
    assert not result['nodes'] and result['declaration_errors']


@pytest.mark.parametrize('source',[
    '', 'wheels=[]\n', 'wheels=[{url="https://example.invalid/demo.whl"}]\n',
    'archive={url="https://example.invalid/demo.zip",hashes={}}\n',
    'vcs={type="git",url="https://example.invalid/repo"}\n',
    'directory={path="local",editable="yes"}\n',
    'archive={url="https://example.invalid/demo.zip",subdirectory="../outside",hashes={sha256="abc"}}\n',
    'wheels=[{url="https://example.invalid/demo.whl",size=-1,hashes={sha256="abc"}}]\n'])
def test_malformed_sources(tmp_path,source):
    result=parse_lock_project(lock(tmp_path,package(version=None,source=source)))
    assert not result['nodes'] and result['declaration_errors']


def test_conflicting_source_fields(tmp_path):
    result=parse_lock_project(lock(tmp_path,package(version=None,source='directory={path="local"}\n'+ARTIFACT)))
    assert not result['nodes']
    assert 'conflicting' in result['declaration_errors'][0]['message']


def test_sdist_with_empty_wheels_and_json_safe_original_evidence(tmp_path):
    source='sdist={url="https://example.invalid/demo.tar.gz",hashes={sha256="abc"},upload-time=2025-01-01T00:00:00Z}\nwheels=[]\n'
    result=parse_lock_project(lock(tmp_path,package(source=source)))
    row=asdict(result['nodes'][0])
    assert row['lock_record']['sdist']['upload-time']=='2025-01-01T00:00:00+00:00'
    json.dumps(row,allow_nan=False)


def test_explicit_reference_to_inactive_target_does_not_activate_it(tmp_path):
    path=lock(tmp_path,package('core',conditions='dependencies=[{name="leaf"}]\n')+
              package('leaf',conditions='marker="sys_platform == \'win32\'"\n'))
    result=parse_lock_project(path,environment={'sys_platform':'linux'})
    assert [n.name for n in result['nodes']]==['core']
    assert not result['nodes'][0].dependencies
    assert result['nodes'][0].edge_evidence[0]['activation_status']=='inactive'
    assert result['lock_packages'][1].lock_record['marker']=="sys_platform == 'win32'"


@pytest.mark.parametrize('reference',['{name="absent"}','{version="1.0"}'])
def test_missing_or_ambiguous_audit_reference_is_diagnostic(tmp_path,reference):
    path=lock(tmp_path,package('core',conditions='dependencies=['+reference+']\n')+package('leaf'))
    result=parse_lock_project(path)
    assert not result['nodes'] and result['dependency_conflicts']


def test_dependency_reference_matches_nested_raw_source_keys(tmp_path):
    path=lock(tmp_path,package('core',conditions='dependencies=[{vcs={url="https://example.invalid/repo"}}]\n')+
              package('source-leaf',version=None,source='vcs={type="git",url="https://example.invalid/repo",commit-id="abcdef"}\n'))
    result=parse_lock_project(path)
    assert len(result['nodes'])==2
    assert result['nodes'][0].dependencies==[result['nodes'][1].purl]


def test_explicit_cycles_and_duplicate_references(tmp_path):
    path=lock(tmp_path,package('a',conditions='dependencies=[{name="b"},{name="b"}]\n')+
              package('b',conditions='dependencies=[{name="a"}]\n'))
    rows=parse_lock_project(path)['nodes']
    assert all(n.is_circular and len(n.dependencies)==1 for n in rows)


def test_active_duplicate_versions_are_not_merged(tmp_path):
    result=parse_lock_project(lock(tmp_path,package()+package(version='2.0')))
    assert not result['nodes'] and len(result['lock_packages'])==2
    assert result['dependency_conflicts'][0]['reason']=='incompatible_active_lock_identities'


def test_exact_duplicate_records_do_not_duplicate_graph_nodes(tmp_path):
    result=parse_lock_project(lock(tmp_path,package()+package()))
    assert len(result['nodes'])==len(result['lock_packages'])==1
    assert result['lock_documents'][0]['raw_package_count']==2


def test_same_name_version_different_sources_remain_separate(tmp_path):
    refs='dependencies=[{name="demo",index="https://pypi.org/simple/"},{name="demo",index="https://private.example/simple"}]\n'
    path=lock(tmp_path,package('core',conditions=refs)+
        package(conditions='marker="sys_platform == \'linux\'"\n')+
        package(conditions='marker="sys_platform == \'win32\'"\n',source=PUBLIC.replace('https://pypi.org/simple/','https://private.example/simple')))
    result=parse_lock_project(path,environment={'sys_platform':'win32'})
    assert len(result['lock_packages'])==3 and len(result['nodes'])==2
    private=result['nodes'][1]
    assert private.lock_source=={'registry':'https://private.example/simple'}
    assert '?repository_url=' in private.purl
    assert result['nodes'][0].dependencies==[private.purl]


def test_unknown_alternative_identity_blocks_definite_selection(tmp_path):
    path=lock(tmp_path,package()+package(version='2.0',conditions='marker="sys_platform == \'win32\'"\n'))
    result=parse_lock_project(path,environment={})
    assert not result['nodes']
    assert result['dependency_conflicts'][0]['reason']=='unknown_alternative_pylock_record'


def test_selected_package_python_incompatibility_is_an_error(tmp_path):
    path=lock(tmp_path,package(conditions='requires-python=">=3.13"\n'))
    result=parse_lock_project(path,environment={'python_full_version':'3.12.0'})
    assert not result['nodes']
    assert result['declaration_errors'][0]['category']=='incompatible_pylock_package_python'


@pytest.mark.parametrize('selection',[{'extras':['missing']},{'groups':['missing']}])
def test_undeclared_selection_is_not_silently_accepted(tmp_path,selection):
    result=parse_lock_project(lock(tmp_path,package()),**selection)
    assert not result['nodes']
    assert result['declaration_errors'][0]['category']=='unsupported_pylock_selection'


def test_constraints_apply_to_flat_packages_without_edges(tmp_path):
    path=lock(tmp_path,package('core')+package('leaf'))
    decl=write(tmp_path,'requirements.txt','core==1.0\n-c constraints.txt\n')
    write(tmp_path,'constraints.txt','leaf<1\n')
    result=parse_lock_project(path,[decl])
    assert not result['nodes']
    assert result['dependency_conflicts'][0]['reason']=='incompatible_constraint'


def test_declaration_version_conflict_does_not_use_registry(tmp_path):
    lock(tmp_path,package())
    write(tmp_path,'pyproject.toml','[project]\ndependencies=["demo==2.0"]\n')
    result=analyze(tmp_path,ROOT/'target/classes',pypi_client=NoRegistry())
    assert not result['dependencies'] and result['dependency_conflicts']
    assert result['lock_packages'][0]['resolved_version']=='1.0'


def test_explicit_group_selection_does_not_force_default_declarations(tmp_path):
    write(tmp_path,'pylock.toml',(ROOT/'ci/fixtures/pylock-gold/pylock.toml').read_text(encoding='utf-8'))
    write(tmp_path,'pyproject.toml','[project]\ndependencies=["core-app==1.0"]\n[dependency-groups]\ndev=["dev-tool==4.0"]\n')
    result=analyze(tmp_path,ROOT/'target/classes',pypi_client=NoRegistry(),python_groups=['dev'],
                   python_environment={'python_version':'3.12','python_full_version':'3.12.0','sys_platform':'linux'})
    assert {r['name'] for r in result['dependencies']}=={'leaf','dev-tool','workspace-helper'}
    assert not result['dependency_conflicts']
    assert next(d for d in result['declarations'] if d['name']=='core-app')['active_in_graph'] is False


@pytest.mark.parametrize('second',['pylock.production.toml','uv.lock'])
def test_multiple_locks_do_not_create_duplicate_graphs(tmp_path,second):
    path=lock(tmp_path,package())
    write(tmp_path,second,HEADER+package() if second.endswith('.toml') else 'version=1\npackage=[]\n')
    result=analyze(tmp_path,ROOT/'target/classes',pypi_client=NoRegistry())
    assert not result['dependencies']
    assert any(e['category']=='multiple_lock_files' for e in result['declaration_errors'])
    # An explicit file selection remains available without service-name guesses.
    assert len(PythonParser(NoRegistry()).parse(path))==1


def test_unknown_inactive_private_and_unresolved_packages_are_not_scored(tmp_path):
    from integrated_security import pipeline
    path=lock(tmp_path,package('public')+
        package('inactive',conditions='marker="sys_platform == \'win32\'"\n')+
        package('unknown',conditions='marker="platform_machine == \'x86_64\'"\n')+
        package('private',source=PUBLIC.replace('https://pypi.org/simple/','https://private.example/simple'))+
        package('source-tree',version=None,source='directory={path="missing-source"}\n'))
    result=parse_lock_project(path,environment={'sys_platform':'linux'})
    called=[]
    class Client:
        def osv(self,ecosystem,name,version):
            called.append(name)
            return []
    scanned,_,_,priority=pipeline([asdict(n) for n in result['lock_packages']],Client())
    assert called==['public']
    assert {r['package']['name']:r['lookup_status'] for r in scanned['results']}=={
        'public':'no_known_vulnerabilities','inactive':'skipped','unknown':'skipped','private':'skipped','source-tree':'skipped'}
    assert priority['priority_summary']=={}


def test_cyclonedx_preserves_sources_conditions_and_json_dates(tmp_path):
    path=lock(tmp_path,package(conditions='marker="sys_platform == \'linux\'"\n',source=PUBLIC+
        '[packages.tool.audit]\nmeasured=2025-01-01T00:00:00Z\nspecial=nan\n'))
    result=parse_lock_project(path,environment={'sys_platform':'linux'})
    bom=convert_to_cyclonedx({'dependencies':[asdict(n) for n in result['nodes']]})
    report=validate_document(bom)
    assert report['schema_valid'] and report['local_integrity_valid']
    props={p['name']:p['value'] for p in bom['components'][0]['properties']}
    assert json.loads(props['bomerang:lock_record'])['marker']=="sys_platform == 'linux'"
    json.dumps(bom,allow_nan=False)


def test_real_pip_generated_pylock_is_read_without_invented_edges():
    fixture=ROOT/'ci/fixtures/pylock-generated'
    provenance=json.loads((fixture/'provenance.json').read_text(encoding='utf-8'))
    assert provenance['created_by']=='pip'
    assert hashlib.sha256((fixture/'pylock.toml').read_bytes()).hexdigest()==provenance['lock_sha256']
    for name,expected in provenance['wheel_sha256'].items():
        assert hashlib.sha256((fixture/'wheels'/name).read_bytes()).hexdigest()==expected
    parser=PythonParser(NoRegistry())
    rows=parser.parse(fixture/'pylock.toml')
    assert {(r.name,r.resolved_version) for r in rows}=={('pylock-fixture-app','1.0'),('pylock-fixture-leaf','2.0')}
    assert all(r.dependencies==[] for r in rows)
    assert all(r.version_status=='confirmed' for r in rows)
    assert parser.lock_metadata['lock_documents'][0]['created_by']=='pip'
