# Generic base and candidate inventory/closure evidence only. No extraction.
import base64,gzip,hashlib,io,json,pathlib,re,sys,tarfile
P=pathlib.Path(__file__).resolve().parent
plan=json.loads((P/'alpine-amd64-signed-index-plan.json').read_text())
base=set(pathlib.Path(sys.argv[1]).read_text().splitlines());actual=set(pathlib.Path(sys.argv[2]).read_text().splitlines())
expected={p['package']+'-'+p['version'] for p in plan['packages']}
missing=expected-actual
if missing:raise RuntimeError('planned package missing: '+','.join(sorted(missing)))
extras=actual-expected
if not extras<=base:raise RuntimeError('unexpected installed package: '+','.join(sorted(extras-base)))
print('EXACT_PACKAGE_INVENTORY_PASS',len(actual),'planned',len(expected),'base_extras',len(extras))
def safe(s):return not pathlib.PurePosixPath(s).is_absolute() and '..' not in pathlib.PurePosixPath(s).parts and not any(c in s for c in '\x00\n\r')
secret_path=re.compile(r'(^|/)(?:\.env(?:\..*)?|\.git|\.ssh|\.aws|\.railway|\.npmrc|credentials\.json|id_rsa|id_ed25519|secrets?\.json)(/|$)',re.I)
private_path=re.compile(r'^(?:app|workspace|root/\.config|home/[^/]+/\.config|opt/codesaathi)(/|$)',re.I)
secret_text=re.compile(br'-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----|mongodb(?:\+srv)?://[^\s:/]+:[^\s@]+@|gh[pousr]_[A-Za-z0-9]{30,}|AKIA[0-9A-Z]{16}')
rows=[];seen=set()
with tarfile.open(sys.argv[3],mode='r:') as t:
 for e in t:
  name=e.name.removeprefix('./')
  if not name or name=='.':continue
  if not safe(name) or name in seen or secret_path.search(name) or private_path.search(name):raise RuntimeError('unexpected private/unsafe path: '+name)
  seen.add(name)
  if e.mode&0o6000:raise RuntimeError('unexpected setid: '+name)
  row={'path':name,'mode':oct(e.mode),'uid':e.uid,'gid':e.gid,'type':e.type.decode('ascii','replace'),'size':e.size}
  if e.isfile():
   f=t.extractfile(e);h=hashlib.sha256();head=bytearray()
   while b:=f.read(1024*1024):
    h.update(b)
    if len(head)<2000000:head.extend(b[:2000000-len(head)])
   row['sha256']=h.hexdigest()
   if b'\0' not in head and secret_text.search(head):raise RuntimeError('credential indicator: '+name)
  elif e.issym() or e.islnk():row['link']=e.linkname
  elif not e.isdir():raise RuntimeError('unexpected runtime archive type: '+name)
  rows.append(row)
raw=json.dumps(sorted(rows,key=lambda x:x['path']),sort_keys=True,separators=(',',':')).encode()
pathlib.Path(sys.argv[4]).write_bytes(raw)
print('RUNTIME_CLOSURE_EVIDENCE',len(rows),hashlib.sha256(raw).hexdigest(),'bytes',len(raw))
print('GENERIC_CREDENTIAL_PATH_SCAN_PASS (coarse indicator scan only)')
# Generic evidence only; compressed manifest may be reviewed from public job logs.
compressed=gzip.compress(raw,mtime=0);need_size=len(compressed)
if need_size>3000000:raise RuntimeError('closure evidence exceeds log cap')
print('CLOSURE_MANIFEST_GZIP_BASE64_BEGIN')
print(base64.encodebytes(compressed).decode('ascii'),end='')
print('CLOSURE_MANIFEST_GZIP_BASE64_END')
