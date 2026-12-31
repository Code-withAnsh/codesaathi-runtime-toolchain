# Generic local image inventory and closure evidence. No extraction or network.
import base64,gzip,hashlib,json,pathlib,re,sys,tarfile
P=pathlib.Path(__file__).resolve().parent
secret_path=re.compile(r'(^|/)(?:\.env(?:\..*)?|\.git|\.ssh|\.aws|\.railway|\.npmrc|credentials\.json|id_rsa|id_ed25519|secrets?\.json)(/|$)',re.I)
private_path=re.compile(r'^(?:app|workspace|root/\.config|home/[^/]+/\.config|opt/codesaathi)(/|$)',re.I)
secret_text=re.compile(br'-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----|mongodb(?:\+srv)?://[^\s:/]+:[^\s@]+@|gh[pousr]_[A-Za-z0-9]{30,}|AKIA[0-9A-Z]{16}')
def need(ok,msg):
 if not ok:raise RuntimeError(msg)
def safe(s):return not pathlib.PurePosixPath(s).is_absolute() and '..' not in pathlib.PurePosixPath(s).parts and not any(c in s for c in '\x00\n\r')
def clean_path(s):return s.removeprefix('./')
def parse_db(data):
 actual={}
 for block in data.decode('utf8').split('\n\n'):
  fields={l[0]:l[2:] for l in block.splitlines() if len(l)>1 and l[1]==':'}
  if not fields:continue
  name,version=fields.get('P'),fields.get('V')
  need(name and version and name not in actual,'malformed/duplicate installed package DB')
  actual[name]=version
 need(actual,'no installed package database')
 return actual
def verified_versions(base,actual,plan,base_cli,runtime_cli):
 expected={p['package']:p['version'] for p in plan['packages']}
 need(all(actual.get(k)==v for k,v in expected.items()),'planned package missing/wrong version')
 extras={k:v for k,v in actual.items() if k not in expected}
 need(all(base.get(k)==v for k,v in extras.items()),'unexpected installed package')
 # Verify independent explicit legacy apk info listing agrees with exact DB.
 need(set(base_cli.splitlines())=={k+'-'+v for k,v in base.items()},'base apk info/DB mismatch')
 need(set(runtime_cli.splitlines())=={k+'-'+v for k,v in actual.items()},'runtime apk info/DB mismatch')
 return len(actual),len(expected),len(extras)
def resolve_link(name,link,hard):
 l=pathlib.PurePosixPath(link);need(not any(c in link for c in '\x00\n\r'),'unsafe link')
 parts=[] if l.is_absolute() or hard else list(pathlib.PurePosixPath(name).parent.parts)
 for x in l.parts:
  if x in ('/','.',''):continue
  if x=='..':need(parts,'link escapes root');parts.pop()
  else:parts.append(x)
 need(parts,'empty symlink target')
 return '/'.join(parts)
KNOWN_ALIASES={('var/lock','../run/lock'),('var/run','../run'),('etc/mtab','../proc/mounts')}
def read_archive(file,baseline=None):
 rows=[];seen=set();db=None
 with tarfile.open(file,mode='r:') as t:
  for e in t:
   name=clean_path(e.name)
   if not name or name=='.':continue
   need(safe(name) and name not in seen and not secret_path.search(name) and not private_path.search(name),'unexpected private/unsafe path: '+name)
   seen.add(name)
   row={'path':name,'mode':oct(e.mode),'uid':e.uid,'gid':e.gid,'type':e.type.decode('ascii','replace'),'size':e.size}
   if baseline is not None:need(not e.mode&0o6000,'unexpected setid: '+name)
   if e.isfile():
    f=t.extractfile(e);h=hashlib.sha256();head=bytearray();whole=bytearray() if name=='lib/apk/db/installed' else None
    while b:=f.read(1024*1024):
     h.update(b)
     if len(head)<2000000:head.extend(b[:2000000-len(head)])
     if whole is not None:
      whole.extend(b);need(len(whole)<=10000000,'package DB cap')
    row['sha256']=h.hexdigest()
    need(b'\0' in head or not secret_text.search(head),'credential indicator: '+name)
    if whole is not None:db=parse_db(bytes(whole))
   elif e.issym() or e.islnk():
    row['link']=e.linkname;dest=resolve_link(name,e.linkname,e.islnk())
    if baseline is not None and dest.split('/')[0] in ('proc','sys','dev','run'):
     need((e.issym() and (name,e.linkname) in KNOWN_ALIASES) or baseline.get(name)==row,'unexpected sensitive runtime link: '+name)
   elif e.isdir():pass
   else:
    # Base-image special entries must be exactly unchanged; no new devices/FIFO.
    row['devmajor']=e.devmajor;row['devminor']=e.devminor
    need(baseline is None or baseline.get(name)==row,'unexpected special runtime entry: '+name)
   rows.append(row)
 need(db is not None,'installed package database absent')
 return sorted(rows,key=lambda x:x['path']),db
def verify_image_config(config,expected_config_id):
 need(isinstance(config,list) and len(config)==1,'one image config required')
 q=config[0];c=q['Config']
 need(q['Id']==expected_config_id and q['Architecture']=='amd64' and q['Os']=='linux','wrong image identity/platform')
 need(not c.get('ExposedPorts') and not c.get('Volumes') and not c.get('Entrypoint'),'unexpected service/exposure')
 need(c.get('Cmd')==['/bin/false'] and c.get('User')=='0','unexpected image command/user')
 need(all(e.startswith('PATH=') for e in c.get('Env',[])) and not secret_text.search(json.dumps(c).encode()),'unexpected image config environment/credential')
 return q['Id']
def main():
 plan=json.loads((P/'alpine-amd64-signed-index-plan.json').read_text())
 base_rows,base_db=read_archive(sys.argv[1]);rows,actual=read_archive(sys.argv[2],{x['path']:x for x in base_rows})
 counts=verified_versions(base_db,actual,plan,pathlib.Path(sys.argv[3]).read_text(),pathlib.Path(sys.argv[4]).read_text())
 image_id=verify_image_config(json.loads(pathlib.Path(sys.argv[5]).read_text()),sys.argv[6])
 raw=json.dumps(rows,sort_keys=True,separators=(',',':')).encode();pathlib.Path(sys.argv[7]).write_bytes(raw)
 print('EXACT_PACKAGE_INVENTORY_PASS',counts)
 print('GENERIC_IMAGE_CONFIG_PASS',image_id)
 print('RUNTIME_CLOSURE_EVIDENCE',len(rows),hashlib.sha256(raw).hexdigest(),'bytes',len(raw))
 print('GENERIC_CREDENTIAL_PATH_SCAN_PASS (coarse indicator scan only)')
 compressed=gzip.compress(raw,mtime=0);need(len(compressed)<=3000000,'closure evidence exceeds log cap')
 print('CLOSURE_MANIFEST_GZIP_BASE64_BEGIN');print(base64.encodebytes(compressed).decode('ascii'),end='');print('CLOSURE_MANIFEST_GZIP_BASE64_END')
if __name__=='__main__':main()
