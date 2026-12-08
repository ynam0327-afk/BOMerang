"""Read lock evidence without installing packages or contacting a registry.

The inventory is deliberately separate from the selected environment graph.
Freshness is reported as declaration compatibility, never installation proof.
"""
from collections import deque
from dataclasses import dataclass, field
import hashlib
import json
from pathlib import Path
import re
import tomllib
from urllib.parse import quote

from packaging.markers import Marker, default_environment
from packaging.requirements import Requirement
from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name
from packaging.version import Version

from dependency_node import DependencyNode
from requirement_parser import parse_requirement, iter_requirement_lines
from toml_parser import make_declaration, parse_pyproject_document, _parse_poetry_dependency

LOCK_NAMES = ("uv.lock", "poetry.lock", "Pipfile.lock", "pylock.toml")


def is_pylock(file_name):
    return re.fullmatch(r'pylock(?:\.[^.]+)?\.toml', Path(file_name).name) is not None


def is_lock_file(file_name):
    return Path(file_name).name in LOCK_NAMES or is_pylock(file_name)


@dataclass
class LockedNode(DependencyNode):
    version_status: str = "confirmed"
    version_evidence: dict = field(default_factory=dict)
    lock_source: dict = field(default_factory=dict)
    lock_validation_status: str = "unverified"
    active_in_graph: bool = False
    activation_status: str = "unknown"
    is_project: bool = False
    edge_evidence: list = field(default_factory=list)
    dependency_kind: str = "unknown"
    lock_record: dict = field(default_factory=dict)
    optional: bool = False


def marker_active(marker, environment, extras=()):
    if not marker or marker == '*':
        return True
    try:
        # packaging fills omitted values from the host. Reject missing values
        # explicitly when the caller supplied a partial target environment.
        expression = re.sub(r"'[^']*'|\"[^\"]*\"", '', str(marker))
        names = set(re.findall(r"\b(?:python_version|python_full_version|os_name|sys_platform|platform_[a-z_]+|implementation_[a-z_]+)\b", expression))
        if names - environment.keys():
            return None
        return any(Marker(marker).evaluate(dict(environment, extra=extra))
                   for extra in ("", *extras))
    except Exception:
        return None


def python_active(spec, environment):
    if not spec or spec == "*":
        return True
    try:
        value = environment.get("python_full_version")
        # Poetry lock constraints use its version grammar, including ^ and ~.
        normalized = str(_parse_poetry_dependency('python', spec).specifier)
        return SpecifierSet(normalized).contains(value, prereleases=True) if value else None
    except Exception:
        return None


def poetry_content_hash(data, *, include_dependency_groups=True):
    project = {k: v for k, v in data.get("project", {}).items()
               if k in ("requires-python", "dependencies", "optional-dependencies")}
    groups = data.get("dependency-groups", {}) if include_dependency_groups else {}
    poetry = data.get("tool", {}).get("poetry", {})
    relevant = {}
    for key in ("dependencies", "source", "extras", "dev-dependencies", "group"):
        value = poetry.get(key)
        if value is None and (key == "group" or project or groups):
            continue
        relevant[key] = value
    content = {}
    if project:
        content["project"] = project
    if groups:
        content["dependency-groups"] = groups
    content = dict(content, tool={"poetry": relevant}) if content else relevant
    return hashlib.sha256(json.dumps(content, sort_keys=True).encode()).hexdigest()


def _identity(name, version, source):
    public = not source or source == {"registry": "https://pypi.org/simple"}
    purl = "pkg:pypi/" + quote(name, safe="-._")
    if version:
        purl += "@" + quote(version, safe=".-_+")
    if not public:
        # repository_url is a PURL qualifier; preserve source identity even for
        # identical names/versions and distinguish VCS commit references.
        purl += "?repository_url=" + quote(json.dumps(source, sort_keys=True, separators=(",", ":")), safe="")
    return purl


def parse_lock_projects(lock_paths, declaration_files=(), *, environment=None, extras=(), groups=None):
    """Preserve each lock's evidence; multiple locks never form one active graph.

    Inventory identity is local to a document. In particular, equal PURLs from
    different locks must remain separate observations with their own conditions.
    A caller selecting one lock should continue to use parse_lock_project.
    """
    paths = sorted(set(Path(p).resolve() for p in lock_paths))
    if not paths:
        raise ValueError('At least one lock file is required')
    if any(not is_lock_file(p.name) for p in paths) or len({p.parent for p in paths}) != 1:
        raise ValueError('Lock inventory must contain supported files from one project directory')
    if len(paths) == 1:
        return parse_lock_project(paths[0], declaration_files, environment=environment, extras=extras, groups=groups)
    declarations = tuple(declaration_files)
    extras = tuple(extras)
    groups = None if groups is None else tuple(groups)
    results = [parse_lock_project(p, declarations, environment=environment, extras=extras, groups=groups) for p in paths]
    diagnostic = {'source_file': str(paths[0].parent), 'category': 'multiple_lock_files',
                  'message': 'Multiple lock formats require an explicit lock-file selection',
                  'lock_files': list(map(str, paths))}
    keys = ('lock_packages', 'lock_documents', 'declarations', 'declaration_packages',
            'declaration_errors', 'dependency_conflicts')
    combined = {key: [] for key in keys}
    for path, result in zip(paths, results):
        for document in result['lock_documents']:
            document.update(pre_conflict_validation_status=document['validation_status'],
                            validation_status='conflict', active_package_count=0,
                            environment_status='unknown_conditions')
        for node in result['lock_packages']:
            node.active_in_graph = False
            node.activation_status = 'unknown'
            node.lock_validation_status = 'conflict'
            node.graph_resolution_status = 'multiple_lock_files'
        for declaration in result['declarations']:
            # Keep per-lock validation context instead of letting declaration
            # deduplication select whichever lock happened to be read first.
            original = declaration['declaration_id']
            declaration['original_declaration_id'] = original
            declaration['declaration_id'] = hashlib.sha256((original + '\0' + str(path)).encode()).hexdigest()
            declaration.update(lock_context_file=str(path), active_in_graph=False,
                               activation_status='unknown', lock_validation_status='conflict')
            if declaration.get('resolved_version') is not None:
                declaration.update(lock_candidate_version=declaration['resolved_version'],
                                   lock_candidate_purl=declaration.get('purl'),
                                   resolved_version=None, version_status='unresolved',
                                   purl=_identity(declaration['name'], None, {}))
        for package in result['declaration_packages']:
            package.update(resolved_version=None, version_status='unresolved',
                           purl=_identity(package['name'], None, {}), active_in_graph=False,
                           activation_status='unknown', lock_validation_status='conflict')
        for key in keys:
            combined[key].extend(result[key])
    combined['declaration_errors'].append(diagnostic)
    combined.update(nodes=[], python_marker_environment=results[0]['python_marker_environment'])
    return combined


def parse_lock_project(lock_path, declaration_files=(), *, environment=None, extras=(), groups=None):
    path = Path(lock_path).resolve()
    env = default_environment() if environment is None else dict(environment)
    extras = set(map(canonicalize_name, extras))
    requested_groups = groups
    groups = set(map(canonicalize_name, groups or ()))
    pylock = is_pylock(path.name)
    declarations, errors, constraints, conflicts = [], [], {}, []
    declared_python_specs = []
    inventory, records, roots = {}, {}, []
    document = {"source_file": str(path), "format": path.name, "validation_status": "unverified",
                "freshness_status": "unverified", "errors": errors}

    def error(category, message, **details):
        errors.append(dict(source_file=str(path), category=category, message=str(message), **details))

    def collect(file, constraint=False, visited=None):
        file = Path(file).resolve()
        visited = set() if visited is None else visited
        if (file, constraint) in visited:
            return
        visited.add((file, constraint))
        try:
            if file.name == "pyproject.toml":
                result = parse_pyproject_document(file)
                declarations.extend(result["declarations"])
                errors.extend(result["errors"])
                project_data = tomllib.loads(file.read_text(encoding='utf-8-sig'))
                python_spec = project_data.get('project', {}).get('requires-python')
                if python_spec is None:
                    poetry_python = project_data.get('tool', {}).get('poetry', {}).get('dependencies', {}).get('python')
                    if isinstance(poetry_python, str):
                        python_spec = str(_parse_poetry_dependency('python', poetry_python).specifier)
                if python_spec:
                    declared_python_specs.append(python_spec)
            elif file.name == "Pipfile":
                data = tomllib.loads(file.read_text(encoding="utf-8-sig"))
                requires = data.get('requires', {})
                if requires:
                    declared_python_specs.append('==' + (requires.get('python_full_version') or requires['python_version'] + '.*'))
                for section, scope in (("packages", "runtime"), ("dev-packages", "dev")):
                    for name, value in data.get(section, {}).items():
                        info = value if isinstance(value, dict) else {"version": value}
                        extra_suffix = '[' + ','.join(info['extras']) + ']' if info.get('extras') else ''
                        req = _parse_poetry_dependency(name + extra_suffix, info.get("version", "*"))
                        if info.get("markers"):
                            req = Requirement(str(req) + "; " + info["markers"])
                        row = make_declaration(str(req), scope, file, section + "." + name,
                                               graph_enabled=scope == "runtime", group=scope)
                        row["unsupported_source"] = any(k in info for k in ("git", "path", "file", "ref"))
                        declarations.append(row)
            else:
                for lineno, line in iter_requirement_lines(file.read_text(encoding="utf-8-sig").splitlines()):
                    parsed = parse_requirement(line)
                    if not parsed:
                        raw = line.strip()
                        if raw and not raw.startswith(('#','-')):
                            error('invalid_requirement', raw, declaration_file=str(file), line=lineno)
                        continue
                    kind, value = parsed
                    if kind in ("file", "constraint"):
                        collect(file.parent / value, constraint or kind == "constraint", visited)
                    elif kind == "package":
                        if constraint:
                            constraints.setdefault(canonicalize_name(value.name), []).append(value)
                        else:
                            declarations.append(make_declaration(line, "runtime", file, f"line:{lineno}", requirement=value))
        except Exception as exc:
            error("invalid_declaration_file", exc, declaration_file=str(file))

    for file in dict.fromkeys(map(Path, declaration_files)):
        collect(file)
    # Re-evaluate declarations using the selected target, never host defaults.
    for row in declarations:
        active = marker_active(row.get("marker"), env, extras)
        scope = row.get("scope") or "runtime"
        selected = row.get("graph_enabled", True) or canonicalize_name(scope) in groups
        if row.get('declaration_kind') == 'poetry' and row.get('dependency_group'):
            selected = canonicalize_name(row['dependency_group']) in groups
        elif row.get("optional"):
            selected = canonicalize_name(row.get("dependency_group") or "") in extras
        row.update(marker_active=active, marker_status="unknown" if active is None else "active" if active else "inactive",
                   active_in_graph=selected and active is True)

    try:
        data = json.loads(path.read_text(encoding="utf-8-sig")) if path.name == "Pipfile.lock" else tomllib.loads(path.read_text(encoding="utf-8-sig"))
        if not isinstance(data, dict):
            raise ValueError("Lock document must be an object")
        if pylock:
            from pylock_parser import prepare_pylock
            data, pylock_metadata, diagnostics = prepare_pylock(
                data, environment=env, extras=extras, groups=None if requested_groups is None else groups)
            document.update(pylock_metadata)
            # A pylock's synthetic default group may be deliberately omitted
            # by an explicit group selection. Do not force default runtime
            # declarations back into that selected environment.
            selected_groups = set(document['selected_dependency_groups'])
            defaults_selected = not document['default_groups'] or bool(selected_groups & set(document['default_groups']))
            for declaration in declarations:
                scope = declaration.get('scope') or 'runtime'
                group = canonicalize_name(declaration.get('dependency_group') or scope)
                if declaration.get('optional') and declaration.get('declaration_kind') != 'poetry':
                    enabled = group in extras
                elif scope == 'runtime':
                    enabled = defaults_selected
                else:
                    enabled = group in selected_groups
                declaration['active_in_graph'] = enabled and declaration['marker_active'] is True
            for diagnostic in diagnostics:
                category, message = diagnostic['category'], diagnostic['message']
                error(category, message, **{k: v for k, v in diagnostic.items() if k not in ('category', 'message')})
            packages = data['package']
            global_python = data.get('requires-python')
        elif path.name == "uv.lock":
            if data.get("version") != 1 or data.get("revision", 0) not in range(0, 4):
                raise ValueError("Unsupported uv lock version/revision")
            packages = data["package"]
            global_python = data.get("requires-python")
        elif path.name == "poetry.lock":
            version = str(data.get("metadata", {}).get("lock-version", ""))
            if version not in ("1.0", "1.1", "2.0", "2.1"):
                raise ValueError("Unsupported Poetry lock version: " + version)
            packages = data["package"]
            global_python = data["metadata"].get("python-versions")
            pyproject = path.with_name("pyproject.toml")
            if pyproject.exists() and data["metadata"].get("content-hash"):
                current = poetry_content_hash(tomllib.loads(pyproject.read_text(encoding="utf-8-sig")))
                generated = re.match(r'#.*Poetry ([0-9][^ ]*)',path.read_text(encoding='utf-8-sig').splitlines()[0])
                if current != data['metadata']['content-hash'] and generated and Version(generated[1]) < Version('2.3.0'):
                    current = poetry_content_hash(tomllib.loads(pyproject.read_text(encoding='utf-8-sig')),include_dependency_groups=False)
                    document['hash_scheme'] = 'poetry_before_2.3_dependency_groups_excluded'
                document["freshness_status"] = "hash_verified" if current == data["metadata"]["content-hash"] else "stale"
                if document["freshness_status"] == "stale":
                    error("stale_lock", "Poetry content hash differs from pyproject.toml")
        elif path.name == "Pipfile.lock":
            if data.get("_meta", {}).get("pipfile-spec") != 6:
                raise ValueError("Unsupported or missing Pipfile spec")
            packages = []
            for section in ("default", "develop"):
                for name, item in data.get(section, {}).items():
                    packages.append(dict(item, name=name, _section=section))
            global_python = None
            requires = data["_meta"].get("requires", {})
            if requires:
                global_python = "==" + (requires.get("python_full_version") or requires["python_version"] + ".*")
        else:
            raise ValueError("pylock.toml (PEP 751) is recognized but not supported")
        if not isinstance(packages, list):
            raise ValueError("package must be an array")
        for table in ('manifest', 'extras'):
            if not isinstance(data.get(table, {}), dict):
                raise ValueError(table + ' must be a table')
        if not isinstance(data.get('manifest', {}).get('members', []), list):
            raise ValueError('manifest.members must be an array')
        if any(not isinstance(m,str) for m in data.get('manifest',{}).get('members',[])):
            raise ValueError('manifest.members must contain names')
        if any(not isinstance(v,list) or any(not isinstance(s,str) for s in v) for v in data.get('extras',{}).values()):
            raise ValueError('extras must map names to requirement arrays')
        if not pylock:
            document["lock_version"] = data.get("version", data.get("metadata", {}).get("lock-version", 6))
        document["requires_python"] = global_python
        global_active = python_active(global_python, env)
        python_states = [global_active, *(python_active(spec, env) for spec in declared_python_specs)]
        global_active = False if False in python_states else None if None in python_states else True
        document['declared_requires_python'] = declared_python_specs
        for index, item in enumerate(packages):
            try:
                if not isinstance(item, dict) or not isinstance(item.get("name"), str) or not item["name"]:
                    raise ValueError("Missing package name")
                name = canonicalize_name(item["name"],validate=True)
                source = item.get("source", {})
                if not isinstance(source, dict):
                    raise ValueError("source must be a table")
                source = dict(source)
                version = item.get("version")
                if path.name == "Pipfile.lock":
                    source = {k: item[k] for k in ("git", "ref", "path", "file", "index") if k in item}
                    if not any(k in source for k in ('git','path','file')):
                        indexes = data['_meta'].get('sources', [])
                        matches = [s for s in indexes if s.get('name') == item.get('index')] if item.get('index') else indexes[:1]
                        if len(matches) == 1 and matches[0].get('url'):
                            source = {'registry': matches[0]['url'].rstrip('/')}
                    version = version[2:] if isinstance(version, str) and version.startswith("==") else None
                if version is not None:
                    Version(version)
                elif not source:
                    raise ValueError("Missing version and source")
                project = any(k in source for k in ("editable", "virtual"))
                purl = _identity(name, version, source)
                if purl in inventory and path.name != 'Pipfile.lock':
                    if pylock and records[purl]['_pylock_raw'] == item['_pylock_raw']:
                        inventory[purl].version_evidence.setdefault('records', [records[purl]['_pylock_record']]).append(item['_pylock_record'])
                        continue
                    if all(records[purl].get(k) == v for k, v in item.items()) and len(records[purl]) == len(item) + 1:
                        continue
                    # Keep environment records separate when package identity
                    # alone cannot describe different dependency branches.
                    condition = hashlib.sha256(json.dumps(item, sort_keys=True).encode()).hexdigest()[:16]
                    purl += ('&' if '?' in purl else '?') + 'lock_record=' + condition
                    if purl in inventory:
                        continue
                marks = item.get("resolution-markers", [])
                if not isinstance(marks, list):
                    raise ValueError("resolution-markers must be an array")
                marker = item.get("markers")
                if isinstance(marker, dict):
                    selected_groups = {"main", *groups}
                    package_groups = item.get('groups', [item.get('category','main')])
                    values = [marker.get(g, '*') for g in package_groups if canonicalize_name(g) in selected_groups]
                    marker = None if '*' in values else " or ".join("(" + v + ")" for v in values) or "python_version < '0'"
                states = ([global_active, item['_pylock_state']] if pylock else
                          [global_active, python_active(item.get("python-versions"), env), marker_active(marker, env, extras)])
                if marks:
                    values = [marker_active(m, env, extras) for m in marks]
                    states.append(True if True in values else None if None in values else False)
                applicable = False if False in states else None if None in states else True
                scopes = item.get("groups", [item.get("category", "main")])
                if not isinstance(item.get('optional',False),bool):
                    raise ValueError('optional must be a boolean')
                if not isinstance(scopes, list) or not scopes or any(not isinstance(s, str) for s in scopes):
                    raise ValueError("groups must be a nonempty array of names")
                for table in ('optional-dependencies', 'dev-dependencies', *(() if path.name == 'Pipfile.lock' else ('extras',))):
                    mapping = item.get(table, {})
                    if not isinstance(mapping, dict) or any(not isinstance(v, list) for v in mapping.values()):
                        raise ValueError(table + ' must map names to arrays')
                raw_dependencies = item.get('dependencies', [] if path.name == 'uv.lock' else {})
                if not isinstance(raw_dependencies, (dict,list)):
                    raise ValueError('dependencies must be a table or array')
                if not pylock and isinstance(raw_dependencies,list) and any(not isinstance(e,dict) or not isinstance(e.get('name'),str) for e in raw_dependencies):
                    raise ValueError('dependency array entries must have a name')
                if path.name == "Pipfile.lock":
                    if not isinstance(item.get('extras',[]),list) or any(not isinstance(e,str) for e in item.get('extras',[])):
                        raise ValueError('Pipfile extras must be an array of names')
                    scopes = ["runtime" if item["_section"] == "default" else "dev"]
                    selected_applicable = applicable if scopes[0] == 'runtime' or 'dev' in groups else False
                    if purl in inventory:
                        old = inventory[purl]
                        old.scopes = sorted(set(old.scopes) | set(scopes))
                        old.lock_record['pipfile_records'].append(dict(item))
                        for key, state in (('_applicable',applicable),('_selected_applicable',selected_applicable)):
                            prior = records[purl][key]
                            records[purl][key] = True if True in (prior,state) else None if None in (prior,state) else False
                        old.version_evidence['environment_applicable'] = records[purl]['_applicable']
                        continue
                node = LockedNode(name=name, ecosystem="pypi", resolved_version=version, purl=purl,
                                  scope="runtime" if "main" in scopes else scopes[0], scopes=scopes,
                                  source_file=str(path), source_files=[str(path)], lock_source=source,
                                  markers=[str(m) for m in [*marks, marker] if m],
                                  optional=item.get('optional',False),
                                  lock_record={k: item[k] for k in ('optional', 'dependencies', 'optional-dependencies', 'dev-dependencies',
                                      'markers', 'resolution-markers', 'python-versions', 'extras', 'groups', 'category') if k in item},
                                  is_project=project, version_status="confirmed" if version else "unresolved",
                                  version_evidence={"kind": "lock_file", "source_file": str(path), "record": index,
                                                    "environment_applicable": applicable},
                                  activation_status="unknown" if applicable is None else "inactive")
                if path.name == 'Pipfile.lock':
                    node.extras = sorted({canonicalize_name(e) for e in item.get('extras',[])})
                if pylock:
                    node.lock_record = item['_pylock_raw']
                    node.markers = [node.lock_record['marker']] if 'marker' in node.lock_record else []
                    node.version_evidence.update(format='pylock', record=item['_pylock_record'])
                    node.requirement_contexts.append({'kind':'pylock_selection',
                        'extras':document['selected_extras'], 'dependency_groups':document['selected_dependency_groups'],
                        'default_groups':document['default_groups'], 'marker':node.lock_record.get('marker'),
                        'environment_applicable':applicable})
                inventory[purl] = node
                records[purl] = dict(item, _applicable=applicable)
                if path.name == 'Pipfile.lock':
                    records[purl]['_selected_applicable'] = selected_applicable
                    node.lock_record['pipfile_records'] = [dict(item)]
            except Exception as exc:
                error("invalid_package", exc, record=index)
    except Exception as exc:
        error("invalid_or_unsupported_lock", exc)
        document["validation_status"] = "invalid"
        data = {}

    def conflict(name, spec, parent, reason, candidates):
        record = dict(required_package=name, required_specifier=spec, requiring_purl=parent,
                      selected_version=None, direct_versions=[n.resolved_version for n in candidates],
                      reason=reason, source_file=str(path))
        if record not in conflicts:
            conflicts.append(record)

    def select(name, spec="", source=None, version=None, parent=None, url=None):
        name = canonicalize_name(name)
        all_candidates = [n for n in inventory.values() if n.name == name]
        candidates = []
        for node in all_candidates:
            if records[node.purl].get('_selected_applicable', records[node.purl]['_applicable']) is not True:
                continue
            if source is not None and node.lock_source != source and not (
                    isinstance(source,str) and node.lock_source.get('reference') == source):
                continue
            if version is not None and node.resolved_version != version:
                continue
            if url:
                continue  # Direct URLs require source equivalence, not a name match.
            try:
                conditions = [(r,marker_active(str(r.marker) if r.marker else None,env)) for r in constraints.get(name,[])]
                if any(state is None for _,state in conditions):
                    conflict(name,spec,parent,'unknown_constraint_marker',all_candidates)
                    return None
                reqs = [spec, *(str(r.specifier) for r,state in conditions if state is True)]
                if any(s and (not node.resolved_version or not SpecifierSet(s).contains(node.resolved_version, prereleases=True)) for s in reqs):
                    continue
                candidates.append(node)
            except Exception:
                continue
        if len(candidates) != 1:
            conflict(name, spec, parent, "ambiguous_lock_target" if len(candidates) > 1 else "incompatible_or_missing_lock_target", all_candidates)
            return None
        return candidates[0]

    for declaration in declarations:
        if not declaration["active_in_graph"]:
            continue
        req = Requirement(declaration["requirement"])
        target = select(req.name, str(req.specifier), url=req.url or declaration.get("unsupported_source"))
        if target:
            target.declarations.append(declaration)
            target.source_files = sorted(set(target.source_files + [declaration["source_file"]]))
            target.declared_versions.append(str(req.specifier))
            target.extras = sorted(set(target.extras) | {canonicalize_name(e) for e in req.extras})
            target.dependency_kind = "direct"
            declaration.update(purl=target.purl, resolved_version=target.resolved_version, version_status=target.version_status)
            roots.append(target.purl)
    projects = [n for n in inventory.values() if n.is_project]
    # Local project records carry dependency roots and workspace edges. They
    # belong to metadata, not the third-party component inventory.
    if pylock:
        # PEP 751 packages are selected independently of the optional audit graph.
        # Missing edges must not drop selected packages or fabricate closure.
        roots = [n.purl for n in inventory.values() if records[n.purl]['_applicable'] is True]
        for purl in roots:
            node = inventory[purl]
            for requirement in constraints.get(node.name, []):
                state = marker_active(str(requirement.marker) if requirement.marker else None, env, extras)
                if state is None:
                    conflict(node.name,str(requirement.specifier),None,'unknown_constraint_marker',[node])
                elif state and requirement.specifier and (node.resolved_version is None or not
                        requirement.specifier.contains(node.resolved_version,prereleases=True)):
                    conflict(node.name,str(requirement.specifier),None,'incompatible_constraint',[node])
    elif projects:
        members = set(data.get('manifest', {}).get('members', []))
        roots.extend(n.purl for n in projects if records[n.purl]["_applicable"] is True and
                     (n.lock_source.get('editable', n.lock_source.get('virtual')) == '.' or n.name in members))
    elif not declarations or path.name == 'Pipfile.lock':
        # Standalone locks have no known direct roots. Poetry/Pipenv encode
        # categories, so selected nonoptional packages can still be reported.
        for n in inventory.values():
            item = records[n.purl]
            if item.get('_selected_applicable',item['_applicable']) is True and not item.get("optional", False) and (set(n.scopes) & {"main", "runtime", *groups}):
                roots.append(n.purl)
        if path.name == 'poetry.lock':
            for extra in extras:
                for raw in data.get('extras', {}).get(extra, []):
                    try:
                        target = select(Requirement(raw).name)
                        if target:
                            roots.append(target.purl)
                    except Exception as exc:
                        error('invalid_extra', exc)

    def root_scopes(node):
        if node.declarations:
            return sorted({d.get('scope') or 'runtime' for d in node.declarations})
        if pylock:
            return ['runtime']  # Flat selected inventory, with no invented project-root depth.
        if path.name == 'poetry.lock' and node.optional:
            selected_scopes = ['optional:' + extra for extra in extras
                               if any(canonicalize_name(Requirement(raw).name) == node.name
                                      for raw in data.get('extras',{}).get(extra,[]))]
            if selected_scopes:
                return selected_scopes
        return ['runtime'] if path.name == 'uv.lock' else node.scopes

    queue = deque((purl, 0 if inventory[purl].is_project else 1, root_scopes(inventory[purl]))
                  for purl in dict.fromkeys(roots))
    expanded = {}
    while queue:
        purl, depth, incoming_scopes = queue.popleft()
        node = inventory[purl]
        # Revisit when a later parent requests a new extra.
        effective_scopes = sorted(set(incoming_scopes) | (set(node.scopes) if purl in expanded else set()))
        context = (tuple(sorted(node.extras)), tuple(effective_scopes))
        if expanded.get(purl) == context:
            continue
        previous_depth = node.depth if purl in expanded else depth
        expanded[purl] = context
        node.active_in_graph = True
        node.activation_status = "active"
        node.depth = min(previous_depth, depth)
        node.scopes = effective_scopes
        node.scope = 'runtime' if 'runtime' in effective_scopes else effective_scopes[0]
        item = records[purl]
        edges = []
        raw_edges = item.get("dependencies", [])
        if isinstance(raw_edges, dict):
            for name, values in raw_edges.items():
                for value in values if isinstance(values, list) else [values]:
                    info = value if isinstance(value, dict) else {"version": value}
                    edges.append(dict(info, name=name, _poetry=True))
        elif isinstance(raw_edges, list):
            edges.extend(raw_edges)
        else:
            error("invalid_dependencies", "dependencies must be a table or array", purl=purl)
        for extra, values in item.get("optional-dependencies", {}).items():
            if canonicalize_name(extra) in (extras if node.is_project else set(node.extras)):
                edges.extend(dict(e, _scope='optional:' + extra) if isinstance(e, dict) else e for e in values)
        for group, values in item.get("dev-dependencies", {}).items():
            if canonicalize_name(group) in groups:
                edges.extend(dict(e, _scope=group) if isinstance(e, dict) else e for e in values)
        for edge in edges:
            try:
                if pylock:
                    from pylock_parser import reference_matches
                    matches = [n for n in inventory.values() if reference_matches(edge, records[n.purl]['_pylock_raw'])]
                    selected = [n for n in matches if n.active_in_graph or records[n.purl]['_applicable'] is True]
                    unknown = [n for n in matches if records[n.purl]['_applicable'] is None]
                    state = 'unknown' if unknown else 'active' if len(selected) == 1 else 'inactive'
                    node.edge_evidence.append({'reference': edge, 'activation_status': state,
                                               'candidate_purls': [n.purl for n in matches]})
                    if not matches or len(selected) > 1:
                        conflict(str(edge.get('name',node.name)),edge.get('version'),purl,
                                 'ambiguous_pylock_reference' if matches else 'missing_pylock_reference',matches)
                    elif len(selected) == 1 and not unknown and selected[0].purl not in node.dependencies:
                        node.dependencies.append(selected[0].purl)
                    continue
                if not isinstance(edge, dict) or "name" not in edge:
                    raise ValueError("Dependency must contain a name")
                active = marker_active(edge.get("marker", edge.get("markers")), env, node.extras)
                py = python_active(edge.get("python"), env)
                if active is not True or py is not True:
                    node.edge_evidence.append(dict(edge=edge, activation_status="inactive" if active is False or py is False else "unknown"))
                    continue
                if edge.get("optional"):
                    selected_names = {canonicalize_name(Requirement(v).name)
                                      for extra_name, values in item.get('extras',{}).items()
                                      if canonicalize_name(extra_name) in node.extras for v in values}
                    if canonicalize_name(edge["name"]) not in selected_names:
                        continue
                spec = str(_parse_poetry_dependency(edge["name"], edge.get("version", "*")).specifier) if edge.get("_poetry") else ""
                target = select(edge["name"], spec, edge.get("source"),
                                None if edge.get("_poetry") else edge.get("version"), purl)
                if target:
                    if target.purl not in node.dependencies:
                        node.dependencies.append(target.purl)
                    if target.dependency_kind == 'unknown':
                        target.dependency_kind = 'direct' if node.is_project else 'transitive'
                    requested_extras = edge.get("extra", edge.get("extras", []))
                    if isinstance(requested_extras,str):
                        requested_extras = [requested_extras]
                    target.extras = sorted(set(target.extras) | {canonicalize_name(e) for e in requested_extras})
                    queue.append((target.purl, depth + 1, [edge['_scope']] if '_scope' in edge else node.scopes))
            except Exception as exc:
                error("invalid_dependency", exc, purl=purl)

    # A selected environment cannot install two identities of the same distribution.
    by_name = {}
    for node in inventory.values():
        if node.active_in_graph and not node.is_project:
            by_name.setdefault(node.name, []).append(node)
    for name, selected in by_name.items():
        if len(selected) > 1:
            distinct = len({(n.resolved_version,json.dumps(n.lock_source,sort_keys=True)) for n in selected}) > 1
            conflict(name,None,None,'incompatible_active_lock_identities' if distinct else 'overlapping_lock_records',selected)
        elif pylock and any(n.name == name and records[n.purl]['_applicable'] is None for n in inventory.values()):
            conflict(name,None,None,'unknown_alternative_pylock_record',selected)
    # A conflict prevents declaration precedence. Keep exact lock evidence in
    # inventory but do not assert an environment graph from an inconsistent lock.
    if document["validation_status"] != "invalid":
        document["validation_status"] = "invalid" if errors else "conflict" if conflicts else "compatible" if declarations else "structure_verified"
    valid = document["validation_status"] in ("compatible", "structure_verified")
    if document["freshness_status"] == "unverified" and declarations and valid:
        document["freshness_status"] = "declarations_compatible_not_full_freshness_proof"
    if not valid:
        for declaration in declarations:
            if declaration.get('resolved_version') is not None:
                declaration['lock_candidate_version'] = declaration['resolved_version']
                declaration['lock_candidate_purl'] = declaration.get('purl')
                declaration.update(resolved_version=None,version_status='unresolved',active_in_graph=False,
                                   purl=_identity(declaration['name'],None,{}))
    for node in inventory.values():
        node.lock_validation_status = document["validation_status"]
        node.dependency_conflicts = [c for c in conflicts if c["required_package"] == node.name or c["requiring_purl"] == node.purl]
        if not valid:
            node.active_in_graph = False
            node.activation_status = "unknown"
        node.graph_resolution_status = "lock_environment_selected" if valid else "lock_validation_failed"
    for c in conflicts:
        c['lock_project'] = str(path.parent)
    active = {p: n for p, n in inventory.items() if n.active_in_graph and not n.is_project}
    for node in active.values():
        node.dependencies = sorted(p for p in node.dependencies if p in active)
    # Determine cycle membership iteratively, including self edges.
    for start in active:
        seen, pending = set(), list(active[start].dependencies)
        while pending:
            p = pending.pop()
            if p == start:
                active[start].is_circular = True
                break
            if p not in seen and p in active:
                seen.add(p)
                pending.extend(active[p].dependencies)
    document["package_count"] = len(inventory)
    document["active_package_count"] = len(active)
    document['environment_status'] = ('unknown_conditions' if any(
        n.activation_status == 'unknown' or any(e.get('activation_status') == 'unknown' for e in n.edge_evidence)
        for n in inventory.values()) else 'evaluated')
    declaration_packages = []
    for declaration in declarations:
        declaration.setdefault('purl', _identity(declaration['name'], declaration.get('resolved_version'), {}))
        declaration_packages.append(dict(name=declaration['name'], ecosystem='pypi', purl=declaration['purl'],
            resolved_version=declaration.get('resolved_version'), declared_version=declaration.get('declared_version'),
            version_status=declaration.get('version_status', 'unresolved'), dependencies=[], depth=1,
            scope=declaration.get('scope'), source_files=[declaration['source_file']], declarations=[declaration],
            usage_status='declaration_inventory_not_installed_graph'))
    return {"nodes": list(active.values()), "lock_packages": list(inventory.values()), "lock_documents": [document],
            "declarations": declarations, "declaration_packages": declaration_packages, "declaration_errors": errors,
            "dependency_conflicts": conflicts, "python_marker_environment": env}
