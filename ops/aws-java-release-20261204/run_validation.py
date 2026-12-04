#!/usr/bin/env python3
"""BOMerang POST/GET regression tester. No source mutation or service restart."""
import argparse, io, json, os, time, zipfile
from pathlib import Path
from datetime import datetime, timezone
from urllib.request import Request,urlopen
from urllib.error import HTTPError,URLError

def mkzip(files):
    f=io.BytesIO()
    with zipfile.ZipFile(f,'w',zipfile.ZIP_DEFLATED) as z:
        for name,content in files.items():z.writestr(name,content)
    return f.getvalue()

def request(url, data=None, mode='graph', timeout=120, extra=None):
    if data is not None:
        boundary='BOMERANG_TEST_20261204'
        form=(f'--{boundary}\r\nContent-Disposition: form-data; name="mode"\r\n\r\n{mode}\r\n').encode()
        if extra:
            for k,v in extra.items():form+=(f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n').encode()
        form+=(f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="test.zip"\r\nContent-Type: application/zip\r\n\r\n').encode()+data+(f'\r\n--{boundary}--\r\n').encode()
        req=Request(url, data=form, headers={'Content-Type':f'multipart/form-data; boundary={boundary}'}, method='POST')
    else:req=Request(url)
    try:
        with urlopen(req,timeout=timeout) as resp:
            status=resp.status; body=resp.read()
    except HTTPError as exc:status=exc.code;body=exc.read()
    try: payload=json.loads(body)
    except Exception:payload={'raw':body[:250].decode('utf8','replace')}
    return status,payload

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--max-zip-files',type=int,default=3000,help='현재 서비스 파일 수 상한; java-review=5000, full-benchmark=25000')
    ap.add_argument('--base',default='http://127.0.0.1:8000')
    ap.add_argument('--nvd',action='store_true',help='NVD 외부 조회 추가(느릴 수 있음)')
    ap.add_argument('--out',default='/home/ubuntu')
    args=ap.parse_args()
    base=args.base.rstrip('/')
    out=Path(args.out)/('bomerang_validation_'+datetime.now().strftime('%Y%m%d_%H%M%S'))
    out.mkdir(parents=True,exist_ok=False)
    records=[]
    def check(name,endpoint,blob=None,mode='graph',expected=200,condition=None,extra=None):
        start=time.monotonic()
        try:
            status,d=request(base+endpoint,blob,mode,240,extra)
            ok=status==expected and (condition(d) if condition else True)
            err=None
        except Exception as e:
            status=None;d={};ok=False;err=str(e)
        rec={'test':name,'pass':bool(ok),'http':status,'expected_http':expected,'elapsed_sec':round(time.monotonic()-start,3),'analysis_status':d.get('analysis_status'),'package_count':d.get('package_count'),'finding_count':d.get('finding_count'),'duration_ms':d.get('duration_ms'),'security_diagnostics':d.get('security_diagnostics'),'error':d.get('detail') or err}
        records.append(rec)
        (out/(f'{len(records):02d}_{name}.json')).write_text(json.dumps(d,ensure_ascii=False,indent=2),encoding='utf8')
        print(f'{"PASS" if ok else "FAIL"} {name}: HTTP {status}; {rec["elapsed_sec"]}s',flush=True)
        return d
    good=lambda d:d.get('analysis_status') in ('success','partial_success') and isinstance(d.get('duration_ms'),dict) and isinstance(d.get('packages'),list)
    pkgs=lambda d:good(d) and any(p.get('name','').lower()=='requests' and p.get('resolved_version')=='2.31.0' for p in d['packages'])
    print('===== BOMerang AWS full regression =====',flush=True)
    check('health','/api/health',condition=lambda d:d.get('status')=='ok')
    graph=check('graph','/api/analyze/zip',mkzip({'requirements.txt':'requests==2.31.0\n'}),condition=pkgs)
    jid=graph.get('id','')
    if jid:
        check('result_download',f'/api/results/{jid}',condition=lambda d:d.get('id')==jid)
        st,_=request(base+f'/api/results/{jid}/download/sbom')
        # response is JSON if valid, ensure CycloneDX format
        check('sbom_download',f'/api/results/{jid}/download/sbom',condition=lambda d:d.get('bomFormat')=='CycloneDX')
    else:
        records.append({'test':'result_download','pass':False,'error':'graph request did not return job ID'})
        records.append({'test':'sbom_download','pass':False,'error':'graph request did not return job ID'})
    sec=check('osv','/api/analyze/zip',mkzip({'requirements.txt':'requests==2.31.0\n'}),mode='security',condition=lambda d:good(d) and isinstance(d.get('security_diagnostics'),dict) and d['security_diagnostics'].get('osv')=='completed' and d['security_diagnostics'].get('osv_failed')==0)
    con=check('constraints','/api/analyze/zip',mkzip({'requirements.txt':'-c constraints.txt\nurllib3>=1.26,<3\n','constraints.txt':'urllib3==2.2.3\n'}),condition=lambda d:good(d) and any(p.get('name','').lower()=='urllib3' and p.get('resolved_version')=='2.2.3' for p in d['packages']))
    check('invalid_zip','/api/analyze/zip',b'bad zip',expected=400)
    check('empty_zip','/api/analyze/zip',mkzip({}),expected=400)
    check('invalid_mode','/api/analyze/zip',mkzip({'requirements.txt':'requests==2.31.0'}),mode='bogus',expected=400)
    check('unsafe_zip','/api/analyze/zip',mkzip({'../escape.txt':'hello'}),expected=400)
    check('file_count_limit','/api/analyze/zip',mkzip({f'f{i}.txt':'x' for i in range(args.max_zip_files+1)}),expected=413)
    if args.nvd:
        check('nvd','/api/analyze/zip',mkzip({'requirements.txt':'requests==2.31.0\n'}),mode='security',extra={'nvd':'true'},condition=good)
    summary={'timestamp_utc':datetime.now(timezone.utc).isoformat(),'total':len(records),'passed':sum(r['pass'] for r in records),'failed':sum(not r['pass'] for r in records),'tests':records, 'disclaimer':'API smoke/regression only; does not establish 20-repository correctness, CVE precision/recall, or timeout fault-injection coverage'}
    (out/'summary.json').write_text(json.dumps(summary,ensure_ascii=False,indent=2),encoding='utf8')
    print(f'RESULT: {summary["passed"]}/{summary["total"]} PASS; failed {summary["failed"]}; folder {out}',flush=True)
    if summary['failed']:raise SystemExit(1)

if __name__=='__main__':main()
