import io,tarfile,tempfile,pathlib,unittest,json
import inventory as i
def tar(path,entries):
 with tarfile.open(path,'w') as t:
  for name,kind,content in entries:
   x=tarfile.TarInfo(name);x.type=kind
   if kind==tarfile.REGTYPE:x.size=len(content);t.addfile(x,io.BytesIO(content))
   elif kind==tarfile.SYMTYPE:x.linkname=content;t.addfile(x)
   else:t.addfile(x)
DB=b'P:apk-tools\nV:3.0.15-r0\n\n'
class Evidence(unittest.TestCase):
 def test_actual_db_format_and_inventory(self):
  b=i.parse_db(DB);self.assertEqual(b,{'apk-tools':'3.0.15-r0'})
  self.assertEqual(i.verified_versions(b,b,{'packages':[{'package':'apk-tools','version':'3.0.15-r0'}]},'apk-tools-3.0.15-r0\n','apk-tools-3.0.15-r0\n'),(1,1,0))
  with self.assertRaises(RuntimeError):i.verified_versions(b,b,{'packages':[{'package':'apk-tools','version':'wrong'}]},'apk-tools-3.0.15-r0','apk-tools-3.0.15-r0')
 def test_normal_baseline_and_exact_alias(self):
  with tempfile.TemporaryDirectory() as d:
   base=pathlib.Path(d)/'base.tar';candidate=pathlib.Path(d)/'candidate.tar'
   r=[('lib/apk/db/installed',tarfile.REGTYPE,DB),('dev/stdout',tarfile.SYMTYPE,'/proc/self/fd/1')]
   tar(base,r);tar(candidate,r+[('etc/mtab',tarfile.SYMTYPE,'../proc/mounts'),('usr/bin/example',tarfile.REGTYPE,b'public tool')])
   rows,db=i.read_archive(base);out,adb=i.read_archive(candidate,{x['path']:x for x in rows});self.assertEqual(adb,db);self.assertEqual(len(out),4)
   tar(candidate,r+[('etc/evil',tarfile.SYMTYPE,'../proc/self')])
   with self.assertRaises(RuntimeError):i.read_archive(candidate,{x['path']:x for x in rows})
 def test_credential_and_traversal_reject(self):
  with tempfile.TemporaryDirectory() as d:
   f=pathlib.Path(d)/'x.tar'
   for name in ('root/.ssh/id_rsa','../escape'):
    tar(f,[('lib/apk/db/installed',tarfile.REGTYPE,DB),(name,tarfile.REGTYPE,b'example')])
    with self.assertRaises(RuntimeError):i.read_archive(f,{})
 def test_image_config_no_env_credentials(self):
  cfg=[{'Id':'sha256:'+'a'*64,'Architecture':'amd64','Os':'linux','Config':{'Cmd':['/bin/false'],'User':'0','Env':['PATH=/usr/bin:/bin']}}]
  self.assertEqual(i.verify_image_config(cfg,cfg[0]['Id']),cfg[0]['Id'])
  cfg[0]['Config']['Env'].append('SECRET=fake')
  with self.assertRaises(RuntimeError):i.verify_image_config(cfg,cfg[0]['Id'])
if __name__=='__main__':unittest.main()
