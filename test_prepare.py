# Actual signed public Alpine package metadata sample verified against official
# publisher RSA signature and index Q1 in the diagnostic after CI failure.
import io,tarfile,unittest
import prepare
P=next(p for p in prepare.PLAN['packages'] if p['package']=='alpine-baselayout')
DATA='2cef5183afbeeba5463c0c3962e5eeac2d222e68ed01c4567dea697a290e8342'
SAMPLE='pkgname = alpine-baselayout\npkgver = 3.8.0-r0\narch = noarch\ndatahash = '+DATA+'\n'
class Identity(unittest.TestCase):
 def test_actual_signed_noarch_sample(self):
  self.assertEqual(P['architecture'],'x86_64')
  self.assertEqual(prepare.verify_signed_identity(SAMPLE,P,DATA),'noarch')
 def test_exact_amd64_supported(self):
  self.assertEqual(prepare.verify_signed_identity(SAMPLE.replace('arch = noarch','arch = x86_64'),P,DATA),'x86_64')
 def test_other_arch_rejected(self):
  with self.assertRaises(RuntimeError):prepare.verify_signed_identity(SAMPLE.replace('arch = noarch','arch = aarch64'),P,DATA)
 def test_payload_identity_remain_strict(self):
  with self.assertRaises(RuntimeError):prepare.verify_signed_identity(SAMPLE,P,'0'*64)
  with self.assertRaises(RuntimeError):prepare.verify_signed_identity(SAMPLE.replace('pkgver = 3.8.0-r0','pkgver = 3.8.0-r1'),P,DATA)
 def test_noarch_native_binary_rejected(self):
  def payload(data):
   b=io.BytesIO()
   with tarfile.open(fileobj=b,mode='w') as t:
    x=tarfile.TarInfo('usr/share/example');x.size=len(data);t.addfile(x,io.BytesIO(data))
   return b.getvalue()
  self.assertEqual(prepare.audit_payload(payload(b'generic text'),'noarch')['links'],0)
  with self.assertRaises(RuntimeError):prepare.audit_payload(payload(b'\x7fELFexample'),'noarch')
  prepare.audit_payload(payload(b'\x7fELFexample'),'x86_64')
 def test_exact_signed_rootfs_aliases_only(self):
  def payload(path,link):
   b=io.BytesIO()
   with tarfile.open(fileobj=b,mode='w') as t:
    x=tarfile.TarInfo(path);x.type=tarfile.SYMTYPE;x.linkname=link;t.addfile(x)
   return b.getvalue()
  digest='63b5c249fa89dbcbe29a0aa1f01d963678b7002de4c00906b1c18f2c48eb30ab'
  for path,link in [('var/lock','../run/lock'),('var/run','../run')]:
   self.assertEqual(prepare.audit_payload(payload(path,link),'noarch',digest)['links'],1)
   with self.assertRaises(RuntimeError):prepare.audit_payload(payload(path,link),'noarch','0'*64)
  for path,link in [('var/evil','../run/lock'),('var/run','../proc/self'),('var/run','../run/secret')]:
   with self.assertRaises(RuntimeError):prepare.audit_payload(payload(path,link),'noarch',digest)
 def test_exact_signed_mtab_alias_only(self):
  def payload(path,link):
   b=io.BytesIO()
   with tarfile.open(fileobj=b,mode='w') as t:
    x=tarfile.TarInfo(path);x.type=tarfile.SYMTYPE;x.linkname=link;t.addfile(x)
   return b.getvalue()
  digest='3dbb28771844818821ac22a1fc99ebd5fcb99ce2ebc39a5e931773ecde8061c8'
  self.assertEqual(prepare.audit_payload(payload('etc/mtab','../proc/mounts'),'noarch',digest)['links'],1)
  for path,link,sha in [('etc/mtab','../proc/mounts','0'*64),('etc/mtab','../proc/self','3dbb28771844818821ac22a1fc99ebd5fcb99ce2ebc39a5e931773ecde8061c8'),('etc/evil','../proc/mounts',digest)]:
   with self.assertRaises(RuntimeError):prepare.audit_payload(payload(path,link),'noarch',sha)
if __name__=='__main__':unittest.main()
