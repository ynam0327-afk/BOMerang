"""Lock evidence regressions. A registry call is always a test failure."""
from dataclasses import asdict
import json
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parent
sys.path[:0] = [str(ROOT / 'python-parser'), str(ROOT / 'python-security-integration'), str(ROOT)]
from python_parser import PythonParser
from lock_parser import parse_lock_project, poetry_content_hash
from integrated_parser import analyze
from cyclonedx_converter import convert_to_cyclonedx


class Offline:
    def get_available_versions(self, *args, **kwargs):
        pytest.fail('Lock analysis contacted registry')

    get_dependencies = get_available_versions


def write(tmp, name, text):
    file = tmp / name
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(text, encoding='utf-8')
    return file


def uv(tmp, body, prefix='version=1\nrequires-python=">=3.9"\n'):
    return write(tmp, 'uv.lock', prefix + body)


def package(name='demo', version='1.2', **kwargs):
    text = f'\n[[package]]\nname="{name}"\nversion="{version}"\n'
    for key, value in kwargs.items():
        text += key.replace('_', '-') + '=' + value + '\n'
    return text


def graph(tmp, **kwargs):
    return analyze(tmp, ROOT / 'target/classes', pypi_client=Offline(), **kwargs)


def test_uv_standalone_offline(tmp_path):
    file = uv(tmp_path, package('Foo_Bar', dependencies='[{name="leaf"}]') + package('leaf'))
    parser = PythonParser(Offline())
    rows = parser.parse(file)
    assert {r.name for r in rows} == {'foo-bar', 'leaf'}
    assert rows[0].dependencies == ['pkg:pypi/leaf@1.2']
    assert rows[0].version_status == 'confirmed'
    assert parser.supports('uv.lock')


@pytest.mark.parametrize('requirement,expected', [('demo>=1,<2', 'compatible'), ('demo==1.2', 'compatible'),
                                              ('demo==2', 'conflict'), ('missing>=1', 'conflict')])
def test_declaration_precedence(tmp_path, requirement, expected):
    uv(tmp_path, package())
    write(tmp_path, 'pyproject.toml', f'[project]\ndependencies=["{requirement}"]\n')
    result = graph(tmp_path)
    assert result['lock_documents'][0]['validation_status'] == expected
    assert len(result['files']) == 2
    if expected == 'compatible':
        assert result['dependencies'][0]['resolved_version'] == '1.2'
        assert result['declarations'][0]['version_status'] == 'confirmed'
    else:
        assert result['dependencies'] == []
        assert result['dependency_conflicts']
        assert result['lock_packages'][0]['resolved_version'] == '1.2'


def test_pyproject_unrelated_lock_inventory_is_not_active(tmp_path):
    uv(tmp_path, package() + package('unused'))
    write(tmp_path, 'pyproject.toml', '[project]\ndependencies=["demo"]\n')
    result = graph(tmp_path)
    assert [r['name'] for r in result['dependencies']] == ['demo']
    assert len(result['lock_packages']) == 2


def test_multiple_versions_environment_branch(tmp_path):
    uv(tmp_path, package(version='1.2', resolution_markers='["python_version < \'3.12\'"]') +
       package(version='2.0', resolution_markers='["python_version >= \'3.12\'"]'))
    write(tmp_path, 'pyproject.toml', '[project]\ndependencies=["demo>=1"]\n')
    for minor, version in [('3.11', '1.2'), ('3.12', '2.0')]:
        result = graph(tmp_path, python_environment={'python_version': minor, 'python_full_version': minor + '.0'})
        assert len(result['lock_packages']) == 2
        assert [r['resolved_version'] for r in result['dependencies']] == [version]


def test_ambiguous_version_not_chosen(tmp_path):
    uv(tmp_path, package() + package(version='2.0'))
    write(tmp_path, 'pyproject.toml', '[project]\ndependencies=["demo"]\n')
    result = graph(tmp_path)
    assert result['dependencies'] == []
    assert result['dependency_conflicts'][0]['reason'] == 'ambiguous_lock_target'


def test_source_identity(tmp_path):
    uv(tmp_path, package(source='{registry="https://one.example/simple"}') +
       package(source='{registry="https://two.example/simple"}'))
    result = graph(tmp_path)
    assert len({r['purl'] for r in result['lock_packages']}) == 2
    assert all('?repository_url=' in r['purl'] for r in result['lock_packages'])


def test_uv_edge_version_source_disambiguation(tmp_path):
    uv(tmp_path, package('root', dependencies='[{name="demo",version="1.2",source={registry="https://one.example/simple"}}]') +
       package(source='{registry="https://one.example/simple"}') + package(version='2.0'))
    write(tmp_path, 'pyproject.toml', '[project]\ndependencies=["root"]\n')
    result = graph(tmp_path)
    assert {r['name'] for r in result['dependencies']} == {'root', 'demo'}
    assert next(r for r in result['dependencies'] if r['name'] == 'root')['dependencies'][0].startswith('pkg:pypi/demo@1.2?')


@pytest.mark.parametrize('platform,expected', [('win32', {'root', 'windows'}), ('linux', {'root'})])
def test_os_marker(tmp_path, platform, expected):
    uv(tmp_path, package('root', dependencies='[{name="windows",marker="sys_platform == \'win32\'"}]') + package('windows'))
    write(tmp_path, 'pyproject.toml', '[project]\ndependencies=["root"]\n')
    result = graph(tmp_path, python_environment={'sys_platform': platform, 'python_full_version': '3.12.0'})
    assert {r['name'] for r in result['dependencies']} == expected


def test_unknown_environment_not_activated(tmp_path):
    file = uv(tmp_path, package(resolution_markers='["sys_platform == \'win32\'"]'), prefix='version=1\n')
    result = parse_lock_project(file, environment={})
    assert not result['nodes']
    assert result['lock_packages'][0].activation_status == 'unknown'


def test_workspace_optional_and_groups(tmp_path):
    uv(tmp_path, package('workspace', source='{virtual="."}', dependencies='[{name="demo"}]') +
       '[package.optional-dependencies]\nweb=[{name="extra"}]\n[package.dev-dependencies]\ndev=[{name="tool"}]\n' +
       package() + package('extra') + package('tool'))
    write(tmp_path, 'pyproject.toml', '[project]\nname="workspace"\ndependencies=["demo"]\n')
    assert {r['name'] for r in graph(tmp_path)['dependencies']} == {'demo'}
    result = graph(tmp_path, python_extras=['web'], python_groups=['dev'])
    assert {r['name'] for r in result['dependencies']} == {'demo', 'extra', 'tool'}
    assert next(r for r in result['dependencies'] if r['name'] == 'tool')['scope'] == 'dev'
    assert next(r for r in result['dependencies'] if r['name'] == 'extra')['scope'] == 'optional:web'
    assert any(r['is_project'] for r in result['lock_packages'])


def test_package_requested_extra(tmp_path):
    uv(tmp_path, package() + '[package.optional-dependencies]\nweb=[{name="leaf"}]\n' + package('leaf'))
    write(tmp_path, 'pyproject.toml', '[project]\ndependencies=["demo[web]"]\n')
    assert {r['name'] for r in graph(tmp_path)['dependencies']} == {'demo', 'leaf'}


def test_cycle_and_duplicate_edges(tmp_path):
    uv(tmp_path, package('a', dependencies='[{name="b"},{name="b"}]') + package('b', dependencies='[{name="a"}]'))
    write(tmp_path, 'pyproject.toml', '[project]\ndependencies=["a"]\n')
    rows = graph(tmp_path)['dependencies']
    assert all(r['is_circular'] for r in rows)
    assert all(len(r['dependencies']) == 1 for r in rows)


@pytest.mark.parametrize('text', ['[broken', 'version=99\npackage=[]', 'version=1\npackage="bad"',
                                 'version=1\n[[package]]\nversion="1"'])
def test_corrupt_lock(tmp_path, text):
    write(tmp_path, 'uv.lock', text)
    result = graph(tmp_path)
    assert result['dependencies'] == []
    assert result['declaration_errors']
    assert result['lock_documents'][0]['validation_status'] == 'invalid'


@pytest.mark.parametrize('pin,conflict', [('1.2', False), ('2', True)])
def test_constraints(tmp_path, pin, conflict):
    uv(tmp_path, package())
    write(tmp_path, 'requirements.txt', 'demo>=1\n-c constraints.txt\n')
    write(tmp_path, 'constraints.txt', f'demo=={pin}\n')
    result = graph(tmp_path)
    assert bool(result['dependency_conflicts']) == conflict
    assert all(r['name'] != 'constraints' for r in result['lock_packages'])


def test_poetry_link_and_hash(tmp_path):
    import tomllib
    project = write(tmp_path, 'pyproject.toml', '[tool.poetry.dependencies]\npython=">=3.9"\ndemo="^1.0"\n')
    digest = poetry_content_hash(tomllib.loads(project.read_text()))
    write(tmp_path, 'poetry.lock', '[metadata]\nlock-version="2.1"\ncontent-hash="' + digest + '"\n' +
          package(dependencies='{leaf="^2.0"}', groups='["main"]') + package('leaf', '2.1') +
          package('tool', groups='["dev"]'))
    result = graph(tmp_path)
    assert result['lock_documents'][0]['freshness_status'] == 'hash_verified'
    assert {r['name'] for r in result['dependencies']} == {'demo', 'leaf'}
    assert result['dependencies'][0]['dependencies'] == ['pkg:pypi/leaf@2.1']
    project.write_text('[tool.poetry.dependencies]\ndemo="^2.0"\n')
    assert graph(tmp_path)['lock_documents'][0]['freshness_status'] == 'stale'


def test_pipfile_default_develop_and_no_invented_edges(tmp_path):
    lock = {'_meta': {'pipfile-spec': 6}, 'default': {'demo': {'version': '==1.2'}, 'leaf': {'version': '==2'}},
            'develop': {'tool': {'version': '==3'}}}
    write(tmp_path, 'Pipfile.lock', json.dumps(lock))
    result = graph(tmp_path)
    assert {r['name'] for r in result['dependencies']} == {'demo', 'leaf'}
    assert all(r['dependencies'] == [] for r in result['dependencies'])
    assert len(result['lock_packages']) == 3
    assert {r['name'] for r in graph(tmp_path, python_groups=['dev'])['dependencies']} == {'demo', 'leaf', 'tool'}
    write(tmp_path, 'Pipfile', '[packages]\ndemo=">=1"\n')
    selected = graph(tmp_path)['dependencies']
    assert {r['name'] for r in selected} == {'demo', 'leaf'}
    assert next(r for r in selected if r['name'] == 'leaf')['dependency_kind'] == 'unknown'


def test_unresolved_vcs(tmp_path):
    write(tmp_path, 'Pipfile.lock', json.dumps({'_meta': {'pipfile-spec': 6}, 'default': {'demo': {'git': 'https://example/repo', 'ref': 'abc'}}}))
    row = graph(tmp_path)['lock_packages'][0]
    assert row['resolved_version'] is None
    assert row['version_status'] == 'unresolved'


def test_sbom(tmp_path):
    uv(tmp_path, package('root', dependencies='[{name="leaf"}]') + package('leaf'))
    write(tmp_path, 'pyproject.toml', '[project]\ndependencies=["root"]\n')
    result = graph(tmp_path)
    bom = convert_to_cyclonedx(result)
    assert {r['purl'] for r in bom['components']} == {r['purl'] for r in result['dependencies']}
    assert any(p['name'] == 'bomerang:version_evidence' for c in bom['components'] for p in c['properties'])
    json.dumps(bom)


def test_pylock_missing_required_fields_diagnostic(tmp_path):
    write(tmp_path, 'pylock.toml', 'lock-version="1.0"\n')
    result = graph(tmp_path)
    assert 'PEP 751' in result['declaration_errors'][0]['message']
    assert 'created-by' in result['declaration_errors'][0]['message']


def test_adjacent_projects_not_cross_linked(tmp_path):
    for name, version in [('one', '1'), ('two', '2')]:
        root = tmp_path / name
        root.mkdir()
        uv(root, package(version=version))
        write(root, 'pyproject.toml', f'[project]\ndependencies=["demo=={version}"]\n')
    result = graph(tmp_path)
    assert {r['resolved_version'] for r in result['dependencies']} == {'1', '2'}
    assert len(result['lock_documents']) == 2


def test_lock_free_behavior_unchanged(tmp_path):
    class Client:
        def get_available_versions(self, name):
            return ['1.0', '2.0']
        def get_dependencies(self, *args, **kwargs):
            return []
    write(tmp_path, 'requirements.txt', 'demo>=1\n-c constraints.txt\n')
    write(tmp_path, 'constraints.txt', 'demo<2\n')
    result = analyze(tmp_path, ROOT / 'target/classes', pypi_client=Client())
    assert result['dependencies'][0]['resolved_version'] == '1.0'
    assert result['dependencies'][0]['version_status'] == 'estimated'
    assert not result['lock_documents']


def test_workspace_member_consumed_once(tmp_path):
    uv(tmp_path, package('workspace', source='{virtual="."}', dependencies='[{name="member",source={editable="member"}}]') +
       package('member', source='{editable="member"}', dependencies='[{name="demo"}]') + package())
    write(tmp_path, 'pyproject.toml', '[project]\nname="workspace"\n')
    write(tmp_path, 'member/pyproject.toml', '[project]\nname="member"\ndependencies=["demo"]\n')
    result = graph(tmp_path)
    assert [r['name'] for r in result['dependencies']] == ['demo']
    assert len(result['declarations']) == 1
    assert len(result['files']) == 3


def test_multiple_lock_formats_are_conflict(tmp_path):
    uv(tmp_path, package())
    write(tmp_path, 'Pipfile.lock', json.dumps({'_meta': {'pipfile-spec':6}, 'default': {'demo': {'version':'==2'}}}))
    result = graph(tmp_path)
    assert not result['dependencies']
    assert result['lock_documents'][0]['validation_status'] == 'conflict'
    assert any(e['category'] == 'multiple_lock_files' for e in result['declaration_errors'])
    assert not any(r['active_in_graph'] for r in result['lock_packages'])


@pytest.mark.parametrize('text', ['{', '[]', '{"default":{"demo":{"version":"==1"}}}',
                                  '{"_meta":{"pipfile-spec":6},"default":{"demo":12}}'])
def test_broken_pipfile_json(tmp_path, text):
    write(tmp_path, 'Pipfile.lock', text)
    result = graph(tmp_path)
    assert result['declaration_errors']
    assert not result['dependencies']


@pytest.mark.parametrize('field,value', [('groups', '[]'), ('optional_dependencies','[]'), ('source','"bad"')])
def test_corrupt_uv_package_tables(tmp_path, field, value):
    uv(tmp_path, package(**{field:value}))
    assert graph(tmp_path)['declaration_errors']


def test_python_version_outside_lock(tmp_path):
    uv(tmp_path, package(), prefix='version=1\nrequires-python=">=3.12"\n')
    result = graph(tmp_path, python_environment={'python_version':'3.9','python_full_version':'3.9.0'})
    assert not result['dependencies']
    assert result['lock_packages'][0]['activation_status'] == 'inactive'
    # A compatible lock range cannot override a stricter project requirement.
    write(tmp_path, 'pyproject.toml', '[project]\nrequires-python=">=3.15"\ndependencies=["demo"]\n')
    result = graph(tmp_path, python_environment={'python_version':'3.14','python_full_version':'3.14.0'})
    assert not result['dependencies']
    assert result['lock_documents'][0]['declared_requires_python'] == ['>=3.15']


def test_poetry_optional_and_group_markers(tmp_path):
    write(tmp_path, 'poetry.lock', '[metadata]\nlock-version="2.1"\n[extras]\nweb=["extra"]\n' +
          package(groups='["main"]') + package('extra', optional='true') +
          package('tool', groups='["dev"]', markers='{dev="sys_platform == \'linux\'"}'))
    result = graph(tmp_path, python_extras=['web'], python_groups=['dev'], python_environment={'sys_platform':'linux'})
    assert {r['name'] for r in result['dependencies']} == {'demo','extra','tool'}


def test_same_identity_environment_records(tmp_path):
    uv(tmp_path, package(resolution_markers='["sys_platform == \'linux\'"]') +
       package(resolution_markers='["sys_platform == \'win32\'"]'),prefix='version=1\n')
    write(tmp_path, 'pyproject.toml', '[project]\ndependencies=["demo"]\n')
    result = graph(tmp_path, python_environment={'sys_platform':'win32'})
    assert len(result['lock_packages']) == 2
    assert len(result['dependencies']) == 1


def test_security_pipeline_public_lock_evidence(tmp_path):
    from integrated_security import pipeline
    uv(tmp_path, package())
    class Client:
        def osv(self, *args):
            return []
    scanned, normalized, matched, priority = pipeline(graph(tmp_path)['dependencies'], Client())
    assert scanned['results'][0]['version_status'] == 'confirmed'
    assert scanned['results'][0]['lookup_status'] == 'no_known_vulnerabilities'
    assert len(priority['results']) == 1
    assert priority['priority_summary'] == {}  # No vulnerability exists to score.


def test_private_source_is_not_scanned_as_public_pypi(tmp_path):
    from integrated_security import pipeline
    uv(tmp_path, package(source='{registry="https://private.example/simple"}'))
    class Client:
        def osv(self, *args):
            pytest.fail('Private source queried as public PyPI')
    scanned, *_ = pipeline(graph(tmp_path)['dependencies'], Client())
    assert scanned['results'][0]['lookup_status'] == 'skipped'
    assert scanned['results'][0]['reason'] == 'non_public_registry_lock_source'
