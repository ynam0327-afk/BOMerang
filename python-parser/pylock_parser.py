"""PEP 751 static evidence adapter, not an installer or dependency resolver.

Convert supported pylock fields into the existing lock graph model. Artifact
files, source directories, VCS repositories and tool tables are never executed
or opened. Package selection is flat and marker-driven; graph edges are audit
references only and never used to activate a package.
"""
from datetime import date, datetime, time, timedelta
import hashlib
import json
import math
from pathlib import PurePosixPath, PureWindowsPath
import re

from packaging.markers import Marker, default_environment
from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name
from packaging.version import Version

_VARIABLES = frozenset(default_environment()) | {'extras', 'dependency_groups', 'extra'}
_SOURCES = ('vcs', 'directory', 'archive', 'sdist', 'wheels')
_HEADER_KEYS = {'lock-version', 'created-by', 'requires-python', 'environments',
                'extras', 'dependency-groups', 'default-groups', 'packages', 'tool'}
_PACKAGE_KEYS = {'name', 'version', 'marker', 'requires-python', 'dependencies', 'index',
                 'attestation-identities', 'tool', *_SOURCES}


def json_ready(value):
    """Preserve TOML dates as ISO values suitable for graph/SBOM JSON."""
    if isinstance(value, (datetime, date, time)):
        return value.isoformat()
    if isinstance(value, dict):
        return {key: json_ready(item) for key, item in value.items()}
    if isinstance(value, list):
        return [json_ready(item) for item in value]
    if isinstance(value, float) and not math.isfinite(value):
        return {'toml_special_float': str(value)}
    return value


def marker_matches(expression, environment, extras=(), groups=()):
    if expression is None:
        return True
    try:
        # packaging fills missing variables from its host by default. A partial
        # explicit target must not silently inherit these values.
        unquoted = re.sub(r"'[^']*'|\"[^\"]*\"", '', expression)
        names = set(re.findall(r'\b[a-z_]+\b', unquoted)) & _VARIABLES
        if 'extra' in names or names - {'extras', 'dependency_groups'} - environment.keys():
            return None
        selected = dict(environment, extras=frozenset(extras), dependency_groups=frozenset(groups))
        return Marker(expression).evaluate(selected, context='lock_file')
    except Exception:
        return None


def _all(states):
    return False if False in states else None if None in states else True


def _any(states):
    return True if True in states else None if None in states else False


def _text(value, label):
    if not isinstance(value, str) or not value:
        raise ValueError(label + ' must be a nonempty string')
    return value


def _names(data, key):
    values = data.get(key, [])
    if not isinstance(values, list):
        raise ValueError(key + ' must be an array of names')
    normalized = [canonicalize_name(_text(v, key), validate=True) for v in values]
    if len(set(normalized)) != len(normalized):
        raise ValueError(key + ' contains duplicate normalized names')
    return normalized


def _python_matches(spec, environment):
    if spec is None:
        return True
    specifiers = SpecifierSet(_text(spec, 'requires-python'))
    value = environment.get('python_full_version')
    return specifiers.contains(value, prereleases=True) if value else None


def _marker(expression):
    if expression is not None:
        Marker(_text(expression, 'marker'))


def _source(record):
    selected = [key for key in _SOURCES if key in record and not (key == 'wheels' and record[key] == [] and 'sdist' in record)]
    if not selected:
        raise ValueError('a package source (wheels/sdist/vcs/directory/archive) is required')
    trees = set(selected) & {'vcs', 'directory', 'archive'}
    if trees and len(selected) != 1:
        raise ValueError('conflicting mutually exclusive package sources')
    if 'index' in record:
        _text(record['index'], 'index')
    for key in selected:
        value = record[key]
        entries = value if key == 'wheels' else [value]
        if not isinstance(entries, list) or not entries:
            raise ValueError(key + ' must contain source records')
        for entry in entries:
            if not isinstance(entry, dict):
                raise ValueError(key + ' source must be a table')
            if not any(entry.get(k) for k in ('url', 'path')):
                raise ValueError(key + ' requires url or path')
            for field in ('url', 'path', 'name', 'subdirectory'):
                if field in entry:
                    _text(entry[field], key + '.' + field)
            if 'subdirectory' in entry:
                sub = entry['subdirectory']
                if PurePosixPath(sub).is_absolute() or PureWindowsPath(sub).anchor or '..' in sub.replace('\\', '/').split('/'):
                    raise ValueError(key + '.subdirectory must stay relative to its source')
            if key == 'vcs':
                _text(entry.get('type'), 'vcs.type')
                _text(entry.get('commit-id'), 'vcs.commit-id')
            elif key == 'directory':
                _text(entry.get('path'), 'directory.path')
                if not isinstance(entry.get('editable', False), bool):
                    raise ValueError('directory.editable must be a boolean')
            else:
                hashes = entry.get('hashes')
                if not isinstance(hashes, dict) or not hashes or any(
                        not isinstance(k, str) or not isinstance(v, str) or not v for k, v in hashes.items()):
                    raise ValueError(key + '.hashes must be a nonempty table of hash strings')
                if 'size' in entry and (type(entry['size']) is not int or entry['size'] < 0):
                    raise ValueError(key + '.size must be a nonnegative integer')
                if 'upload-time' in entry and (not isinstance(entry['upload-time'], datetime) or
                        entry['upload-time'].utcoffset() != timedelta(0)):
                    raise ValueError(key + '.upload-time must be a UTC datetime')
    if trees:
        kind = selected[0]
        details = json_ready(record[kind])
        if kind == 'vcs':
            details = {k: v for k, v in details.items() if k != 'requested-revision'}
        return {kind: details}
    if 'index' in record:
        return {'registry': record['index'].rstrip('/')}
    # No index is asserted by the standard when this field is absent. Do not
    # classify arbitrary artifact locations as public PyPI packages. Full source
    # evidence remains in lock_record; a compact fingerprint keeps PURLs usable.
    artifacts = {key: json_ready(record[key]) for key in selected}
    digest = hashlib.sha256(json.dumps(artifacts, sort_keys=True).encode()).hexdigest()
    return {'artifacts_sha256': digest}


def reference_matches(reference, package):
    """PEP 751 audit references compare supplied keys, including nested keys."""
    for key, value in reference.items():
        if key not in package:
            return False
        if isinstance(value, dict):
            if not isinstance(package[key], dict) or not reference_matches(value, package[key]):
                return False
        elif key == 'name' and isinstance(value, str) and isinstance(package[key], str):
            if canonicalize_name(value) != canonicalize_name(package[key]):
                return False
        elif package[key] != value:
            return False
    return True


def prepare_pylock(data, *, environment, extras=(), groups=None):
    """Validate static schema, preserve raw records, and evaluate flat selection."""
    warnings, errors = [], []
    version = data.get('lock-version')
    match = re.fullmatch(r'(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)', version) if isinstance(version, str) else None
    if not match or match[1] != '1':
        raise ValueError('PEP 751 unsupported or invalid lock-version: ' + str(version))
    creator = _text(data.get('created-by'), 'PEP 751 created-by')
    if not isinstance(data.get('packages'), list):
        raise ValueError('PEP 751 packages must be an array of tables')
    if 'tool' in data and not isinstance(data['tool'],dict):
        raise ValueError('PEP 751 tool must be a table')
    declared_extras = _names(data, 'extras')
    declared_groups = _names(data, 'dependency-groups')
    defaults = _names(data, 'default-groups')
    selected_extras = set(map(canonicalize_name, extras))
    selected_groups = set(defaults if groups is None else map(canonicalize_name, groups))
    if selected_extras - set(declared_extras) or selected_groups - set(declared_groups) - set(defaults):
        errors.append({'category': 'unsupported_pylock_selection', 'message': 'Requested extras/groups are not declared by this pylock'})
    environments = data.get('environments')
    if environments is not None and not isinstance(environments, list):
        raise ValueError('PEP 751 environments must be an array of marker strings')
    for expression in environments or []:
        _marker(expression)
    global_state = _all([_python_matches(data.get('requires-python'), environment),
                         _any([marker_matches(m, environment, selected_extras, selected_groups)
                               for m in environments]) if environments is not None else True])
    if match[2] != '0':
        warnings.append({'category': 'unsupported_pylock_minor', 'message': 'Unknown minor version; inventory retained, activation unverified'})
        global_state = _all([global_state, None])
    for key in data.keys() - _HEADER_KEYS:
        warnings.append({'category': 'unknown_pylock_key', 'message': key})
    normalized = []
    for index, raw in enumerate(data['packages']):
        try:
            if not isinstance(raw, dict):
                raise ValueError('package record must be a table')
            name = canonicalize_name(_text(raw.get('name'), 'packages.name'), validate=True)
            version_value = raw.get('version')
            if version_value is not None:
                Version(_text(version_value, 'packages.version'))
                if 'vcs' in raw or 'directory' in raw:
                    raise ValueError('source-tree packages must not assert a stable package version')
            _marker(raw.get('marker'))
            py_state = _python_matches(raw.get('requires-python'), environment)
            mark_state = marker_matches(raw.get('marker'), environment, selected_extras, selected_groups)
            state = _all([global_state, mark_state, py_state])
            if global_state is True and mark_state is True and py_state is False:
                errors.append({'category': 'incompatible_pylock_package_python', 'record': index,
                               'message': name + ' is selected by its marker but requires a different Python version'})
            source = _source(raw)
            if 'tool' in raw and not isinstance(raw['tool'],dict):
                raise ValueError('packages.tool must be a table')
            attestations = raw.get('attestation-identities',[])
            if not isinstance(attestations,list) or any(not isinstance(a,dict) or not isinstance(a.get('kind'),str) for a in attestations):
                raise ValueError('attestation-identities must be tables with a kind string')
            references = raw.get('dependencies', [])
            if not isinstance(references, list) or any(not isinstance(ref, dict) or not ref for ref in references):
                raise ValueError('packages.dependencies must be an array of nonempty identifying tables')
            for key in raw.keys() - _PACKAGE_KEYS:
                warnings.append({'category': 'unknown_pylock_package_key', 'record': index, 'message': key})
            normalized.append({'name': name, 'version': version_value, 'source': source,
                               'dependencies': json_ready(references), '_pylock_raw': json_ready(raw),
                               '_pylock_state': state, '_pylock_record': index})
        except Exception as exc:
            errors.append({'category': 'invalid_pylock_package', 'record': index, 'message': str(exc)})
    metadata = {'lock_version': data['lock-version'], 'created_by': creator,
                'supported_extras': declared_extras, 'supported_dependency_groups': declared_groups,
                'default_groups': defaults, 'selected_extras': sorted(selected_extras),
                'selected_dependency_groups': sorted(selected_groups), 'environments': environments,
                'target_environment_status': 'unknown' if global_state is None else 'compatible' if global_state else 'incompatible',
                'version_support': 'supported' if match[2] == '0' else 'unverified_minor',
                'artifact_integrity_status': 'not_checked', 'attestation_verification_status': 'not_checked',
                'raw_top_level': json_ready({k: v for k, v in data.items() if k != 'packages'}),
                'raw_package_count': len(data['packages']), 'warnings': warnings}
    return {'package': normalized, 'requires-python': data.get('requires-python')}, metadata, errors
