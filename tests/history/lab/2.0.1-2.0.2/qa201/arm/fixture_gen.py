if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID,ExtendedKeyUsageOID
import datetime as dt,sys
def gen(target):
 root,leaf=[ec.generate_private_key(ec.SECP256R1()) for i in range(2)]
 name=lambda n:x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,n)])
 for key in (root,leaf):
  ca=key is root
  c=x509.CertificateBuilder().subject_name(name('arm-test-ca' if ca else 'unit.test')).issuer_name(name('arm-test-ca')).public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(dt.datetime(2026,1,1,tzinfo=dt.timezone.utc)).not_valid_after(dt.datetime(2027,1,1,tzinfo=dt.timezone.utc)).add_extension(x509.BasicConstraints(ca=ca,path_length=None),critical=True)
  if not ca: c=c.add_extension(x509.SubjectAlternativeName([x509.DNSName('unit.test')]),False).add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),False)
  (target/('trust.crt' if ca else 'serve.crt')).write_bytes(c.sign(root,hashes.SHA256()).public_bytes(serialization.Encoding.PEM))
 (target/'synthetic.key').write_bytes(leaf.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
if __name__=='__main__':gen(Path(sys.argv[1]))
