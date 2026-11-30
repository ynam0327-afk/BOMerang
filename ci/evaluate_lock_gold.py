"""Score manually authored lock gold; never derive expected answers from parser output."""
from collections import defaultdict
import argparse
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'python-parser'), str(ROOT / 'python-security-integration'), str(ROOT)]
from lock_parser import parse_lock_project

GOLD = ROOT / 'ci/fixtures/lock-gold'
LOCKS = {'uv':'uv.lock','poetry':'poetry.lock','pipfile':'Pipfile.lock'}


def score_sets(actual, expected):
    tp = len(actual & expected)
    fp, fn = len(actual - expected), len(expected - actual)
    precision = tp / (tp + fp) if tp + fp else (1.0 if not expected else 0.0)
    recall = tp / (tp + fn) if tp + fn else 1.0
    return dict(tp=tp,fp=fp,fn=fn,precision=precision,recall=recall,
                f1=2*precision*recall/(precision+recall) if precision+recall else 0.0,
                missing=sorted(expected-actual),unexpected=sorted(actual-expected))


def evaluate(parse_project=None):
    parse_project = parse_lock_project if parse_project is None else parse_project
    gold = json.loads((GOLD/'expected.json').read_text(encoding='utf-8'))
    cases = []
    for case in gold['cases']:
        directory = GOLD / case['format']
        declaration = directory / ('Pipfile' if case['format']=='pipfile' else 'pyproject.toml')
        env = {'python_version':case['python'],'python_full_version':case['python']+'.0',
               'sys_platform':case['platform'],'os_name':'nt' if case['platform']=='win32' else 'posix',
               'platform_system':'Windows' if case['platform']=='win32' else 'Linux',
               'implementation_name':'cpython','platform_python_implementation':'CPython'}
        result = parse_project(directory/LOCKS[case['format']], [declaration], environment=env,
                                    extras=case.get('extras',()),groups=case.get('groups',()))
        expected = {tuple(p) for p in case['packages']}
        actual = {(n.name,n.resolved_version) for n in result['nodes']}
        by_purl = {n.purl:n for n in result['nodes']}
        edges = {(n.name+'@'+str(n.resolved_version),by_purl[p].name+'@'+str(by_purl[p].resolved_version))
                 for n in result['nodes'] for p in n.dependencies if p in by_purl}
        names = score_sets({p[0] for p in actual},{p[0] for p in expected})
        pairs = score_sets(actual,expected)
        edge_score = score_sets(edges,{tuple(e) for e in case['edges']})
        # Evaluate actual package predicate outputs, not an independent call
        # to the same marker evaluator. Reachability is scored above instead.
        predicates = {n.name+'@'+str(n.resolved_version): n.version_evidence.get('environment_applicable')
                      for n in result['lock_packages']}
        judgments = {k:{'expected':v,'actual':predicates.get(k)} for k,v in case['markers'].items()}
        correct = sum(v['expected'] is v['actual'] for v in judgments.values())
        cases.append(dict(id=case['id'],format=case['format'],packages=names,identities=pairs,
            version_match={'correct':len(actual & expected),'total':len(expected),
                           'rate':len(actual & expected)/len(expected)},
            edges=edge_score,edge_exact_set=not edge_score['fp'] and not edge_score['fn'],
            marker={'correct':correct,'total':len(judgments),'accuracy':correct/len(judgments),'judgments':judgments},
            validation_status=result['lock_documents'][0]['validation_status'],
            conflicts=result['dependency_conflicts'],errors=result['declaration_errors']))
    aggregates = {}
    for fmt in LOCKS:
        selected = [c for c in cases if c['format']==fmt]
        totals = {}
        for key in ('packages','identities','edges'):
            tp,fp,fn = (sum(c[key][n] for c in selected) for n in ('tp','fp','fn'))
            p = tp/(tp+fp) if tp+fp else (1.0 if not fn else 0.0)
            r = tp/(tp+fn) if tp+fn else 1.0
            totals[key] = dict(tp=tp,fp=fp,fn=fn,precision=p,recall=r,f1=2*p*r/(p+r) if p+r else 0.0)
        for key, denominator in (('version_match','total'),('marker','total')):
            correct,total = (sum(c[key][n] for c in selected) for n in ('correct',denominator))
            totals[key] = dict(correct=correct,total=total,accuracy=correct/total if total else None)
        totals['edge_exact_set_accuracy'] = sum(c['edge_exact_set'] for c in selected)/len(selected)
        aggregates[fmt] = totals
    return {'gold_construction':gold['construction'],
        'fixture_sha256':{str(p.relative_to(GOLD)):hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(GOLD.rglob('*')) if p.is_file()},
        'parser_source_sha256':hashlib.sha256(Path(parse_project.__code__.co_filename).read_bytes()).hexdigest(),
        'metric_definitions':{
        'packages':'Micro name-set Precision/Recall/F1 over active third-party packages in each environment.',
        'identities':'Micro name+version-set Precision/Recall/F1.',
        'version_match':'Correct name+version pairs / expected pairs; missing packages count as incorrect.',
        'edges':'Directed name@version pairs; micro P/R/F1 and exact-set case accuracy. Empty expected+actual edges score 1 by convention; not evidence of Pipfile transitive edge recovery.',
        'marker':'Package-level predicate (including python-versions), independent of category/reachability; unknown counts as incorrect for known gold.'},
        'aggregates':aggregates,'cases':cases}


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--parser-source',type=Path,help='Review baseline source snapshot, with passive predicate instrumentation')
    args=parser.parse_args()
    baseline=None
    if args.parser_source:
        import importlib.util
        spec=importlib.util.spec_from_file_location('_lock_review_baseline',args.parser_source)
        module=importlib.util.module_from_spec(spec)
        sys.modules[spec.name]=module
        spec.loader.exec_module(module)
        baseline=module.parse_lock_project
    report=evaluate(baseline)
    args.output.parent.mkdir(parents=True,exist_ok=True)
    args.output.write_text(json.dumps(report,ensure_ascii=False,indent=2),encoding='utf-8')
    print(json.dumps(report['aggregates'],indent=2))
