"""Crée un certificat HTTPS auto-signé pour ExeGuard (dossier cert/).

Usage :  python make_cert.py
Puis  :  streamlit run app_exe.py --server.address 0.0.0.0 --server.sslCertFile cert/cert.pem --server.sslKeyFile cert/key.pem

Attention : un certificat auto-signé chiffre la connexion, mais le navigateur affichera quand même un avertissement
(« certificat non approuvé »), car aucune autorité reconnue ne l'a signé. Pour un cadenas sans avertissement sur
CE PC, utilisez plutôt l'outil mkcert (voir les explications).
"""
import os
import socket
import datetime
import ipaddress
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa


def ip_locale():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


ip = ip_locale()
cle = rsa.generate_private_key(public_exponent=65537, key_size=2048)
nom = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ExeGuard"), x509.NameAttribute(NameOID.ORGANIZATION_NAME, "ExeGuard (local)")])
alt = x509.SubjectAlternativeName([x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1")), x509.IPAddress(ipaddress.ip_address(ip))])
maintenant = datetime.datetime.now(datetime.timezone.utc)
cert = (x509.CertificateBuilder().subject_name(nom).issuer_name(nom).public_key(cle.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(maintenant - datetime.timedelta(days=1))
        .not_valid_after(maintenant + datetime.timedelta(days=365)).add_extension(alt, critical=False)
        .sign(cle, hashes.SHA256()))

os.makedirs("cert", exist_ok=True)
with open("cert/key.pem", "wb") as f:
    f.write(cle.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
with open("cert/cert.pem", "wb") as f:
    f.write(cert.public_bytes(serialization.Encoding.PEM))
print(f"Certificat créé dans le dossier cert/ pour : localhost, 127.0.0.1, {ip}")
