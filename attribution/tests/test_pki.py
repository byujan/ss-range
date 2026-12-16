from cryptography import x509
from cryptography.hazmat.primitives import serialization
from attribution.pki import Pki

def test_issue_client_cert_verifies_against_ca(tmp_path):
    pki = Pki(str(tmp_path)); pki.ensure_ca()
    srv = pki.server_materials()
    assert "BEGIN CERTIFICATE" in srv["ca_cert"] and "BEGIN CERTIFICATE" in srv["server_cert"]
    assert "OpenVPN Static key V1" in srv["tls_crypt"]
    c = pki.issue_client("agent-1")
    ca = x509.load_pem_x509_certificate(c["ca_cert"].encode())
    cert = x509.load_pem_x509_certificate(c["client_cert"].encode())
    # client cert is signed by the CA public key
    ca.public_key().verify(
        cert.signature, cert.tbs_certificate_bytes,
        __import__("cryptography.hazmat.primitives.asymmetric.padding", fromlist=["PKCS1v15"]).PKCS1v15(),
        cert.signature_hash_algorithm)
    assert "BEGIN PRIVATE KEY" in c["client_key"]
    # two clients get distinct certs
    assert pki.issue_client("agent-2")["client_cert"] != c["client_cert"]
