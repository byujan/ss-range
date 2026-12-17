import os, secrets
from datetime import datetime, timedelta, timezone
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding

def _pem_key(key) -> str:
    return key.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()

def _pem_cert(cert) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode()

def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])

def _write_secret(path: str, data: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(data)
    os.chmod(path, 0o600)

class Pki:
    def __init__(self, dir: str):
        self.dir = dir
        os.makedirs(dir, exist_ok=True)
        os.chmod(dir, 0o700)

    def _path(self, name: str) -> str:
        return os.path.join(self.dir, name)

    def ensure_ca(self) -> None:
        if all(os.path.exists(self._path(n)) for n in ("ca.crt", "ca.key", "ta.key")):
            return
        # incomplete/absent CA: regenerate, dropping any stale server materials
        for n in ("server.crt", "server.key"):
            if os.path.exists(self._path(n)):
                os.remove(self._path(n))
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        now = datetime.now(timezone.utc)
        cert = (x509.CertificateBuilder()
            .subject_name(_name("attrib-ca")).issuer_name(_name("attrib-ca"))
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now).not_valid_after(now + timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
        _write_secret(self._path("ca.key"), _pem_key(key))
        with open(self._path("ca.crt"), "w") as f: f.write(_pem_cert(cert))
        # tls-crypt static key (OpenVPN "Static key V1": 256 bytes hex, 16 lines of 32)
        body = secrets.token_bytes(256).hex()
        lines = "\n".join(body[i:i+32] for i in range(0, len(body), 32))
        ta = f"-----BEGIN OpenVPN Static key V1-----\n{lines}\n-----END OpenVPN Static key V1-----\n"
        _write_secret(self._path("ta.key"), ta)

    def _ca(self):
        ca_key = serialization.load_pem_private_key(open(self._path("ca.key"), "rb").read(), None)
        ca_cert = x509.load_pem_x509_certificate(open(self._path("ca.crt"), "rb").read())
        return ca_key, ca_cert

    def _issue(self, cn: str, server: bool) -> tuple[str, str]:
        ca_key, ca_cert = self._ca()
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        now = datetime.now(timezone.utc)
        eku = x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH if server
                                     else x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH])
        # OpenVPN's `remote-cert-tls server` requires the peer cert to carry a Key Usage
        # extension (digitalSignature, plus keyEncipherment for the RSA server cert);
        # without it the handshake fails with "VERIFY KU ERROR".
        ku = x509.KeyUsage(
            digital_signature=True, key_encipherment=server, content_commitment=False,
            data_encipherment=False, key_agreement=False, key_cert_sign=False,
            crl_sign=False, encipher_only=False, decipher_only=False)
        cert = (x509.CertificateBuilder()
            .subject_name(_name(cn)).issuer_name(ca_cert.subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now).not_valid_after(now + timedelta(days=825))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(ku, critical=True)
            .add_extension(eku, critical=False)
            .sign(ca_key, hashes.SHA256()))
        return _pem_cert(cert), _pem_key(key)

    def server_materials(self) -> dict:
        self.ensure_ca()
        if not os.path.exists(self._path("server.crt")):
            cert, key = self._issue("attrib-server", server=True)
            with open(self._path("server.crt"), "w") as f: f.write(cert)
            _write_secret(self._path("server.key"), key)
        return {"ca_cert": open(self._path("ca.crt")).read(),
                "server_cert": open(self._path("server.crt")).read(),
                "server_key": open(self._path("server.key")).read(),
                "tls_crypt": open(self._path("ta.key")).read()}

    def issue_client(self, cn: str) -> dict:
        self.ensure_ca()
        cert, key = self._issue(cn, server=False)
        return {"ca_cert": open(self._path("ca.crt")).read(),
                "client_cert": cert, "client_key": key,
                "tls_crypt": open(self._path("ta.key")).read()}
