import argparse,io,json,pathlib,time,urllib.request,urllib.error,zipfile

def check(base):
 opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
 health=json.load(opener.open(base+'/api/health',timeout=10));assert health.get('status')=='ok',health
 b=io.BytesIO()
 with zipfile.ZipFile(b,'w',zipfile.ZIP_DEFLATED) as z:
  z.writestr('pom.xml','<project><groupId>example.review</groupId><artifactId>parent</artifactId><version>1</version><properties><pin>7.8.9</pin></properties><dependencyManagement><dependencies><dependency><groupId>example.review</groupId><artifactId>maven-child-lib</artifactId><version>${pin}</version></dependency></dependencies></dependencyManagement></project>')
  z.writestr('child/pom.xml','<project><parent><groupId>example.review</groupId><artifactId>parent</artifactId><version>1</version></parent><artifactId>child</artifactId><dependencies><dependency><groupId>example.review</groupId><artifactId>maven-child-lib</artifactId></dependency></dependencies></project>')
  z.writestr('settings.gradle',"rootProject.name='review'");z.writestr('custom/custom.gradle','dependencies { api libs.marker }');z.writestr('gradle/libs.versions.toml','[libraries]\nmarker="example.review:catalog-lib:1.2.3"\n')
 boundary='bomerangPostcheck';body=(f'--{boundary}\r\nContent-Disposition: form-data; name="mode"\r\n\r\ngraph\r\n--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="check.zip"\r\nContent-Type: application/zip\r\n\r\n').encode()+b.getvalue()+f'\r\n--{boundary}--\r\n'.encode()
 request=urllib.request.Request(base+'/api/analyze/zip',data=body,headers={'Content-Type':'multipart/form-data; boundary='+boundary})
 result=json.load(opener.open(request,timeout=60));pairs={(x['name'],x.get('resolved_version')) for x in result.get('packages',[])}
 expected={('maven-child-lib','7.8.9'),('catalog-lib','1.2.3')};assert expected<=pairs,{'expected':sorted(expected),'actual':sorted(pairs)}
 return {'health':'passed','Java_local_parent':'passed','custom_Gradle_catalog':'passed','job_id':result.get('id'),'result_package_count':result.get('package_count')}
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--base',default='http://127.0.0.1:8000');a=p.parse_args();print(json.dumps(check(a.base),ensure_ascii=False,indent=2))
