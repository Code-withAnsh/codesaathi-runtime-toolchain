# DRAFT: offline-locked metadata and package verification. No default invocation.
import base64,hashlib,io,json,os,pathlib,re,subprocess,tarfile,zlib,concurrent.futures
P=pathlib.Path(__file__).resolve().parent
PLAN=json.loads((P/'alpine-amd64-signed-index-plan.json').read_text())
KEY=P/'alpine-index-key.pem'
PINS=json.loads((P/'verified-package-hashes.json').read_text())
SHA=lambda b:hashlib.sha256(b).hexdigest()
def need(ok,message):
 if not ok:raise RuntimeError(message)
def member(raw,limit):
 z=zlib.decompressobj(16+zlib.MAX_WBITS);v=z.decompress(raw,limit+1)
 need(z.eof and len(v)<=limit,'gzip member invalid/oversize')
 return v,raw[:len(raw)-len(z.unused_data)],z.unused_data
def exact_entry(data,name,max_size):
 with tarfile.open(fileobj=io.BytesIO(data),mode='r:') as t:
  matches=[x for x in t.getmembers() if x.name==name and x.isfile() and x.size<=max_size]
  need(len(matches)==1,'metadata entry missing');return t.extractfile(matches[0]).read()
def verify(sig,compressed,tmp):
 t=tmp/'signature.tmp';f=tmp/'signed.tmp';t.write_bytes(sig);f.write_bytes(compressed)
 try:subprocess.run(['openssl','dgst','-sha1','-verify',str(KEY),'-signature',str(t),str(f)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
 finally:t.unlink(missing_ok=True);f.unlink(missing_ok=True)
def download(url,target,exact_size=None,max_size=5000000):
 subprocess.run(['curl','--fail','--silent','--show-error','--connect-timeout','15','--max-time','90','--max-filesize',str(max_size),url,'-o',str(target)],check=True)
 size=target.stat().st_size;need(0<size<=max_size and (exact_size is None or exact_size==size),'download size mismatch')
def parse(fields):
 return {x[0]:x[2:] for x in fields.splitlines() if len(x)>1 and x[1]==':'}
def verify_indexes(tmp):
 indexes={}
 for repo,sha in PLAN['signedIndexSha256'].items():
  f=tmp/(repo+'.tar.gz');download('https://dl-cdn.alpinelinux.org/alpine/v3.25/'+repo+'/x86_64/APKINDEX.tar.gz',f)
  raw=f.read_bytes();need(SHA(raw)==sha,'signed index drift; fresh review required')
  sig,_,payload=member(raw,65536)
  verify(exact_entry(sig,'.SIGN.RSA.alpine-devel@lists.alpinelinux.org-6165ee59.rsa.pub',1024),payload,tmp)
  z,_,tail=member(payload,64*1024*1024);need(not tail,'extra index members')
  idx=exact_entry(z,'APKINDEX',64*1024*1024).decode('utf8')
  indexes[repo]={x['P']:x for b in idx.split('\n\n') if (x:=parse(b)).get('P')}
 return indexes
def audit_payload(data,signed_arch,archive_sha=None):
 # Generic build-only evidence. Lexically confined links stay in disposable
 # Docker root; package scripts disabled and setid metadata recorded.
 links=0;special_modes=[]
 with tarfile.open(fileobj=io.BytesIO(data),mode="r:") as t:
  for e in t:
   path=pathlib.PurePosixPath(e.name)
   need(not path.is_absolute() and ".." not in path.parts and not any(c in e.name for c in "\x00\n\r"),"unsafe archive path")
   need(e.isfile() or e.isdir() or e.issym() or e.islnk(),"unexpected special archive type")
   if e.mode&0o6000:special_modes.append(e.name)
   if signed_arch=="noarch" and e.isfile() and e.size>=4:
    need(t.extractfile(e).read(4)!=b"\x7fELF","architecture-independent package contains native ELF")
   if e.issym() or e.islnk():
    l=pathlib.PurePosixPath(e.linkname);need(not any(c in e.linkname for c in "\x00\n\r"),"unsafe link")
    parts=[] if l.is_absolute() or e.islnk() else list(path.parent.parts)
    for x in l.parts:
     if x in ("/",".",""):continue
     if x=="..":
      need(parts,"link escapes container root");parts.pop()
     else:parts.append(x)
    # Only these two ordinary Alpine rootfs aliases from the exact
    # publisher-verified package may resolve inside /run. No generic exception.
    exact_run_alias=(archive_sha=="63b5c249fa89dbcbe29a0aa1f01d963678b7002de4c00906b1c18f2c48eb30ab" and e.issym() and (e.name,e.linkname) in (("var/lock","../run/lock"),("var/run","../run")))
    exact_mtab_alias=(archive_sha=="3dbb28771844818821ac22a1fc99ebd5fcb99ce2ebc39a5e931773ecde8061c8" and e.issym() and (e.name,e.linkname)==("etc/mtab","../proc/mounts"))
    need(parts and (parts[0] not in ("proc","sys","dev","run") or exact_run_alias or exact_mtab_alias),"link to sensitive pseudo-filesystem "+e.name+" -> "+e.linkname)
    links+=1
 return {"links":links,"setidEntries":special_modes}
def verify_signed_identity(pkg,p,actual_datahash):
 def val(k):
  v=re.findall(r'^'+k+r' = (.*)$',pkg,re.M);need(len(v)==1,'pkginfo missing '+p['file']+' field='+k);return v[0]
 for field,expected in (('pkgname',p['package']),('pkgver',p['version']),('datahash',actual_datahash)):
  actual=val(field)
  need(actual==expected,'signed package mismatch '+p['file']+' field='+field+' expected='+expected+' actual='+actual)
 # The signed repository index is for x86_64; architecture-independent
 # packages may have .PKGINFO arch=noarch even though index A:x86_64.
 # The exact signed control Q1 binds this metadata before this function.
 signed_arch=val('arch')
 need(p['architecture']=='x86_64' and signed_arch in ('x86_64','noarch'),'signed package architecture mismatch '+p['file']+' actual='+signed_arch)
 return signed_arch
def main():
 need(SHA(KEY.read_bytes())==PLAN['indexPublicKeyPemSha256'],'key mismatch')
 need(PLAN['platform']=='linux/amd64' and PLAN['packageCount']==87 and len(PLAN['packages'])==87,'plan mismatch')
 need(PINS['schema']=='verified-alpine-amd64-payload-hashes-v1' and PINS['sourceIndexSha256']==PLAN['signedIndexSha256'] and set(PINS['packages'])=={p['file'] for p in PLAN['packages']},'verified package pin mismatch')
 import tempfile
 stage=P/'stage';need(not stage.exists(),'fresh stage required');stage.mkdir(mode=0o700)
 packages=stage/'packages';packages.mkdir()
 with tempfile.TemporaryDirectory(prefix='codesaathi-index-') as t:
  tmp=pathlib.Path(t);idx=verify_indexes(tmp);receipts=[];used=0
  for p in PLAN['packages']:
   need(re.fullmatch(r'[A-Za-z0-9+_.-]+\.apk',p['file']) is not None and p['file']==p['package']+'-'+p['version']+'.apk','invalid filename')
   e=idx[p['repo']][p['package']]
   need(e['V']==p['version'] and e['C']==p['checksum'] and int(e['S'])==p['size'] and e['A']==p['architecture'] and e['L']==p['license'],'package index mismatch')
   used+=p['size'];need(used<=PLAN['archiveBytes']<=500*1024*1024,'byte cap')
   pass
  def get(p):
   f=packages/p['file'];download('https://dl-cdn.alpinelinux.org/alpine/v3.25/'+p['repo']+'/x86_64/'+p['file'],f,exact_size=p['size'],max_size=p['size'])
  with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
   list(pool.map(get,PLAN['packages']))
  for p in PLAN['packages']:
   f=packages/p['file'];raw=f.read_bytes();pin=PINS['packages'][p['file']];need(SHA(raw)==pin['wholeArchiveSha256'],'reviewed whole APK hash mismatch '+p['file']);sig,_,rest=member(raw,65536);control,compressed,payload=member(rest,5*1024*1024)
   verify(exact_entry(sig,'.SIGN.RSA.alpine-devel@lists.alpinelinux.org-6165ee59.rsa.pub',1024),compressed,tmp)
   need('Q1'+base64.b64encode(hashlib.sha1(compressed).digest()).decode()==p['checksum'],'control Q1 mismatch')
   pkg=exact_entry(control,'.PKGINFO',100000).decode()
   signed_arch=verify_signed_identity(pkg,p,SHA(payload))
   need(signed_arch==pin['signedArchitecture'] and SHA(payload)==pin['signedPayloadSha256'],'reviewed signed payload/architecture mismatch '+p['file'])
   expanded,_,tail=member(payload,350*1024*1024);need(not tail,'extra package payload member')
   audit=audit_payload(expanded,signed_arch,SHA(raw))
   receipts.append({**p,'archiveAudit':audit,'signedPackageArchitecture':signed_arch,'wholeArchiveSha256':SHA(raw),'signedPayloadSha256':SHA(payload),'publisherSignatureVerified':True,'indexBindingVerified':True})
  need(used==PLAN['archiveBytes'],'total size mismatch')
  (stage/'packages-verified.json').write_text(json.dumps({'baseImage':PLAN['baseImage'],'signedIndexSha256':PLAN['signedIndexSha256'],'packages':receipts},indent=2)+'\n')
 print('PACKAGE_PAYLOADS_VERIFIED',len(receipts),used)
if __name__=='__main__':main()
