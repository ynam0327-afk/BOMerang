"""Independent hand-authored PEP 751 gold; score known versions separately."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'python-parser'), str(ROOT/'ci')]
from lock_parser import parse_lock_project
from evaluate_lock_gold import score_sets
from packaging import __version__ as packaging_version

GOLD = ROOT/'ci/fixtures/pylock-gold'


def identity(name, version):
    return name + '@' + (version if version is not None else '?')


def evaluate():
    gold = json.loads((GOLD/'expected.json').read_text(encoding='utf-8'))
    cases = []
    totals = {'version_correct':0,'version_total':0,'marker_correct':0,'marker_total':0,
              'unknown_correct':0,'unknown_total':0,'unresolved_correct':0,'unresolved_total':0}
    for case in gold['cases']:
        result = parse_lock_project(GOLD/'pylock.toml', environment=case['environment'],
                                    extras=case.get('extras',()), groups=case.get('groups'))
        expected = {identity(n,v) for n,v in case['packages']}
        actual = {identity(n.name,n.resolved_version) for n in result['nodes']}
        by_purl = {n.purl:identity(n.name,n.resolved_version) for n in result['nodes']}
        edges = {(by_purl[n.purl],by_purl[p]) for n in result['nodes'] for p in n.dependencies if p in by_purl}
        score = score_sets(actual,expected)
        names = score_sets({n.name for n in result['nodes']},{n for n,v in case['packages']})
        edge_score = score_sets(edges,{tuple(e) for e in case['edges']})
        predicates = {identity(n.name,n.resolved_version):n.version_evidence['environment_applicable'] for n in result['lock_packages']}
        known = [(key,state) for key,state in zip(gold['predicate_order'],case['predicates']) if state is not None]
        unknown = [key for key,state in zip(gold['predicate_order'],case['predicates']) if state is None]
        correct = sum(predicates.get(key) is state for key,state in known)
        unknown_correct = sum(key in predicates and predicates[key] is None for key in unknown)
        versions = {identity(n,v) for n,v in case['packages'] if v is not None}
        unresolved = {n for n,v in case['packages'] if v is None}
        unresolved_correct = sum(n.name in unresolved and n.resolved_version is None and n.version_status=='unresolved' for n in result['nodes'])
        totals['version_correct'] += len(actual & versions)
        totals['version_total'] += len(versions)
        totals['marker_correct'] += correct
        totals['marker_total'] += len(known)
        totals['unknown_correct'] += unknown_correct
        totals['unknown_total'] += len(unknown)
        totals['unresolved_correct'] += unresolved_correct
        totals['unresolved_total'] += len(unresolved)
        cases.append({'id':case['id'],'packages':names,'identities':score,'edges':edge_score,
                      'marker_correct':correct,'marker_total':len(known),'unknown_correct':unknown_correct,
                      'unknown_total':len(unknown),'predicates':predicates,
                      'version_correct':len(actual & versions),'version_total':len(versions),
                      'unresolved_correct':unresolved_correct,'unresolved_total':len(unresolved),
                      'validation_status':result['lock_documents'][0]['validation_status'],
                      'conflicts':result['dependency_conflicts'],'errors':result['declaration_errors']})
    aggregate = dict(totals)
    for field in ('packages','identities','edges'):
        tp,fp,fn = (sum(c[field][key] for c in cases) for key in ('tp','fp','fn'))
        p = tp/(tp+fp) if tp+fp else 1.0
        r = tp/(tp+fn) if tp+fn else 1.0
        aggregate[field] = {'tp':tp,'fp':fp,'fn':fn,'precision':p,'recall':r,'f1':2*p*r/(p+r) if p+r else 0.0}
    for field in ('version','marker','unknown','unresolved'):
        aggregate[field+'_accuracy'] = totals[field+'_correct']/totals[field+'_total'] if totals[field+'_total'] else None
    return {'construction':gold['construction'],'cases':cases,'aggregate':aggregate,
            'packaging_version':packaging_version,
            'source_sha256':{name:hashlib.sha256((ROOT/name).read_bytes()).hexdigest() for name in
                             ('python-parser/lock_parser.py','python-parser/pylock_parser.py')},
            'definitions':{'version':'Only explicitly known package versions are scored; missing packages are failures. Unknown version correctness is a separate metric.',
                           'marker':'Known package predicates include the lock environments/requires-python; unknown target variables are scored separately.',
                           'edges':'Only explicit audit references between active records; no inferred closure. Empty/empty scores 1 by convention.'},
            'fixture_sha256':{p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(GOLD.iterdir()) if p.is_file()}}


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    result=evaluate()
    args.output.parent.mkdir(parents=True,exist_ok=True)
    args.output.write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding='utf-8')
    print(json.dumps(result['aggregate'],indent=2))
