"""Portable source build. Requires original repository, JDK 17+ and Python 3."""
import argparse,pathlib,subprocess,tempfile
p=argparse.ArgumentParser();p.add_argument('repository',type=pathlib.Path);p.add_argument('--javac',default='javac');p.add_argument('--out',type=pathlib.Path);a=p.parse_args();r=a.repository.resolve();out=(a.out or r/'target/classes').resolve();out.mkdir(parents=True,exist_ok=True)
jar=r/'src/main/java/com/bomerang/lib/maven-artifact-3.9.9.jar'
if not jar.is_file():raise SystemExit('Required original Maven artifact JAR missing: '+str(jar))
with tempfile.TemporaryDirectory(prefix='bomerang-java-build-') as d:
 sources=[]
 for source in (r/'src/main/java').rglob('*.java'):
  if source.name=='DependencyNodeTest.java':continue
  t=pathlib.Path(d)/source.relative_to(r/'src/main/java');t.parent.mkdir(parents=True,exist_ok=True);t.write_bytes(source.read_bytes().replace(b'\r\n',b'\n'));sources.append(str(t))
 if not sources:raise SystemExit('No Java source files found')
 subprocess.run([a.javac,'-encoding','UTF-8','--release','17','-cp',str(jar),'-d',str(out),*sources],check=True)
print('Built Java 17 classes:',out)
