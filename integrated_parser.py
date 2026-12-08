"""Run existing Python/Java parsers, optionally apply the shared security pipeline."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'python-parser'))
# Import before callers can reorder sys.path toward the legacy parser copy.
import python_parser as _python_parser
if Path(_python_parser.__file__).resolve() != ROOT/'python-parser'/'python_parser.py':
    raise ImportError('Root integrated_parser requires root python-parser; use a fresh process')
from python_security_adapter import parse_python_file,merge_packages,merge_declarations


def analyze(project_dir:Path,java_classes:Path,pypi_client=None,resolve_maven=False,exclude_dirs=None,*,python_environment=None,python_extras=(),python_groups=None)->dict:
    project_dir=Path(project_dir).resolve();java_classes=Path(java_classes).resolve()
    if not project_dir.is_dir():raise ValueError(f'Not a directory: {project_dir}')
    excluded={'.git','target','.venv','venv','__pycache__','.pytest_cache','out',*(exclude_dirs or [])}
    rows=[];files=[];logs=[]
    declarations=[];declaration_packages=[];declaration_errors=[];conflicts=[]
    lock_packages=[];lock_documents=[];consumed=set()
    selected_files = [path for path in sorted(project_dir.rglob('*'))
                      if path.is_file() and not any(p in excluded for p in path.relative_to(project_dir).parts)]
    python_files = [path for path in selected_files if path.name in {'requirements.txt', 'pyproject.toml'}]
    from lock_parser import is_lock_file
    # Consume each locked project once; neighbouring nested projects remain independent.
    for directory in sorted({p.parent for p in selected_files if is_lock_file(p.name)}):
        inputs = [p for p in selected_files if p.parent == directory and
                  (is_lock_file(p.name) or p.name in {'pyproject.toml', 'requirements.txt', 'Pipfile'})]
        locks = [p for p in inputs if is_lock_file(p.name)]
        # uv explicitly lists editable/virtual workspace members. Associate
        # only files already discovered inside the input directory.
        uv_file = directory / 'uv.lock'
        if uv_file in locks:
            import tomllib
            try:
                uv_data = tomllib.loads(uv_file.read_text(encoding='utf-8-sig'))
                for record in uv_data.get('package', []):
                    source_info = record.get('source', {})
                    local = source_info.get('editable', source_info.get('virtual'))
                    if isinstance(local, str):
                        member = (directory / local / 'pyproject.toml').resolve()
                        if member in selected_files and member not in inputs and not any(
                                p.is_file() and is_lock_file(p.name) for p in member.parent.iterdir()):
                            inputs.append(member)
            except (ValueError, TypeError, AttributeError):
                pass  # The lock parser records the format diagnostic.
        entry = directory / 'pyproject.toml' if (directory / 'pyproject.toml') in inputs else locks[0]
        metadata={}
        locked_rows = parse_python_file(entry,pypi_client,metadata=metadata,project_files=inputs,
                    environment=python_environment,extras=python_extras,groups=python_groups,lock_files=locks)
        rows.extend(locked_rows)
        for key, dest in [('declarations',declarations),('declaration_packages',declaration_packages),
                          ('declaration_errors',declaration_errors),('dependency_conflicts',conflicts),
                          ('lock_packages',lock_packages),('lock_documents',lock_documents)]:
            dest.extend(metadata.get(key,[]))
        consumed.update(inputs)
        files.extend(str(p.relative_to(project_dir)) for p in inputs)
    # This is a preflight check before any unlocked registry or Java work. The
    # legacy non-lock parser and PyPI client are host-based, not a cross-target
    # resolver. Reject unsupported selection instead of mislabelling the graph.
    if any(path not in consumed for path in python_files) or not lock_documents:
        _python_parser.validate_unlocked_options(python_environment, python_extras, python_groups)
    for path in selected_files:
        if path in consumed:
            continue
        source=str(path.relative_to(project_dir))
        if path.name in {'requirements.txt','pyproject.toml'}:
            files.append(source)
            metadata={}
            rows.extend(parse_python_file(path,pypi_client,metadata=metadata,project_files=[p for p in python_files if p not in consumed],
                        environment=python_environment,extras=python_extras,groups=python_groups))
            declarations.extend(metadata['declarations'])
            declaration_packages.extend(metadata['declaration_packages'])
            declaration_errors.extend(metadata['declaration_errors'])
            conflicts.extend(metadata['dependency_conflicts'])
        elif path.name == 'pom.xml' or (path.name.endswith(('.gradle', '.gradle.kts')) and path.name not in {'settings.gradle', 'settings.gradle.kts'}):
            files.append(source)
            # Native JVM logs may inherit stdout routing from JAVA_TOOL_OPTIONS.
            # Reset that routing: stdout is exclusively the exporter JSON protocol.
            command=[os.getenv('BOMERANG_JAVA','java'),'-Xlog:disable','-Xlog:all=warning:stderr','-Dfile.encoding=UTF-8','-Dbomerang.projectRoot='+str(project_dir.resolve()),'-cp',str(java_classes),'com.bomerang.JsonDependencyExporter',str(path)]
            if resolve_maven:command.append('--resolve-maven')
            completed=subprocess.run(command,capture_output=True,text=True,encoding='utf-8',errors='replace',check=True,timeout=300)
            if resolve_maven and ('[X]' in completed.stderr or any(line.startswith('[!] POM ') for line in completed.stderr.splitlines())):
                raise RuntimeError(f'Maven remote resolution incomplete for {path}:\n{completed.stderr}')
            if completed.stderr:logs.append({'source_file':source,'stderr':completed.stderr})
            items=json.loads(completed.stdout)
            if not isinstance(items,list):raise ValueError('Java exporter must return array')
            for item in items:
                item['source_files']=sorted(set(item.get('source_files',[]))|{str(path)})
                rows.append(item)
    # A conflict discovered in one file also applies to the retained direct
    # package declared in another selected file.
    from packaging.utils import canonicalize_name
    for row in rows + declaration_packages:
        if str(row.get('ecosystem', '')).lower() != 'pypi':
            continue
        def same_lock_project(conflict):
            if not conflict.get('lock_project'):
                return (row.get('version_evidence') or {}).get('kind') != 'lock_file'
            evidence = row.get('version_evidence') or {}
            if evidence.get('kind') == 'lock_file':
                return evidence.get('source_file') == conflict['source_file']
            return any(Path(f).parent == Path(conflict['lock_project']) for f in row.get('source_files',[]) if f)
        relevant = [c for c in conflicts if same_lock_project(c) and
                    (canonicalize_name(row['name']) == c['required_package'] or row['purl'] == c['requiring_purl'])]
        if relevant:
            row['dependency_conflicts'] = list({json.dumps(c, sort_keys=True): c
                for c in row.get('dependency_conflicts', []) + relevant}.values())
            row['graph_resolution_status'] = 'dependency_conflict'
    from packaging.markers import default_environment
    return {'files':files,'dependencies':merge_packages(rows),'parser_logs':logs,
            'dependency_conflicts':list({json.dumps(c,sort_keys=True):c for c in conflicts}.values()),
            'declarations':merge_declarations(declarations),
            'declaration_packages':merge_packages(declaration_packages),
            'declaration_errors':list({json.dumps(e,sort_keys=True):e for e in declaration_errors}.values()),
            'lock_packages':lock_packages,'lock_documents':lock_documents,
            'python_marker_environment':default_environment() if python_environment is None else python_environment,
            'python_environment_policy':{'non_lock':'host_only; explicit environment/extras/groups are rejected',
                'lock':'static marker selection only; not cross-platform installation or resolver validation'},
            'analysis_notes':['Python marker context is recorded in python_marker_environment; non-lock inputs use host defaults. Not a whole-project version solver.',
                              'Java BOM/scope/exclusion behavior follows existing exporter.',
                              'Direct Python pins are shared across files selected for this analysis; independent environments require separate analyses.']}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('project_dir',type=Path)
    p.add_argument('--java-classes',type=Path,default=ROOT/'target'/'classes')
    p.add_argument('--resolve-maven',action='store_true',help='Fetch Maven POMs using the existing Java resolver')
    p.add_argument('--exclude-dir',action='append',default=[],help='Exclude a directory name at any depth')
    p.add_argument('--python-marker-environment', type=Path, help='JSON target marker environment for lock analysis')
    p.add_argument('--python-extra', action='append', default=[], help='Extra selection for lock-backed Python inputs only')
    p.add_argument('--python-group', action='append', default=None, help='Group selection for lock-backed Python inputs only')
    p.add_argument('--security-output',type=Path,help='Write graph, OSV, normalization, matching and priority results here')
    p.add_argument('--nvd',action='store_true',help='Enrich OSV CVE IDs with NVD metadata; requires --security-output')
    p.add_argument('--cyclonedx',action='store_true',help='Generate CycloneDX SBOM; requires --security-output')
    args=p.parse_args()
    if args.nvd and args.security_output is None:p.error('--nvd requires --security-output')
    if args.cyclonedx and args.security_output is None:p.error('--cyclonedx requires --security-output')
    environment = json.loads(args.python_marker_environment.read_text(encoding='utf-8')) if args.python_marker_environment else None
    try:
        graph=analyze(args.project_dir,args.java_classes,resolve_maven=args.resolve_maven,exclude_dirs=args.exclude_dir,
                      python_environment=environment,python_extras=args.python_extra,python_groups=args.python_group)
    except _python_parser.UnsupportedPythonOptionsError as exc:
        p.error(str(exc))
    if args.security_output is not None:
        from integrated_security import pipeline
        from week7_scan import Client
        out=args.security_output.resolve();out.mkdir(parents=True,exist_ok=True)
        def write(name,data):(out/name).write_text(json.dumps(data,ensure_ascii=False,indent=2),encoding='utf-8')
        write('graph.json',graph);write('packages.json',graph['dependencies'])
        scanned,normalized,matched,priority=pipeline(graph['dependencies'],Client(),args.nvd)
        for name,data in [('scan.json',scanned),('normalized.json',normalized),('matched.json',matched),('priority.json',priority)]:write(name,data)
        if args.cyclonedx:
            from security_sbom_adapter import to_cyclonedx_risk
            from cyclonedx_converter import convert_to_cyclonedx
            risk_data = to_cyclonedx_risk(priority)
            bom = convert_to_cyclonedx(graph,risk_result=risk_data,)
            write('bom.cdx.json', bom)
        graph['security_output']=str(out)
    print(json.dumps(graph,ensure_ascii=False,indent=2))
if __name__=='__main__':main()
