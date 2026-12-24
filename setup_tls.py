import datetime
import ipaddress
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def generate_rsa_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def main():
    root = Path(__file__).resolve().parent
    ca_dir = root / "local_ca"
    server_dir = root / "Bank-Server" / "certs"
    client_dir = root / "Client-App" / "certs"

    for d in (ca_dir, server_dir, client_dir):
        d.mkdir(parents=True, exist_ok=True)

    now = datetime.datetime.now(datetime.timezone.utc)

    # 1. יצירת Root CA ומפתח פרטי של הרשות (חתומה עצמית)
    ca_key = generate_rsa_key()
    ca_name = x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "MyBank Security Project"),
        x509.NameAttribute(NameOID.COMMON_NAME, "MyBank Local Root CA"),
    ])
    ca_ski = x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key())

    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(ca_ski, critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )

    # 2. יצירת מפתח שרת ותעודה החתומה על ידי ה-Root CA
    server_key = generate_rsa_key()
    server_name = x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "MyBank Security Project"),
        x509.NameAttribute(NameOID.COMMON_NAME, "localhost"),
    ])
    server_ski = x509.SubjectKeyIdentifier.from_public_key(server_key.public_key())

    server_cert = (
        x509.CertificateBuilder()
        .subject_name(server_name)
        .issuer_name(ca_cert.subject)
        .public_key(server_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .add_extension(
            x509.SubjectAlternativeName([
                x509.DNSName("localhost"),
                x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
            ]),
            critical=False,
        )
        .add_extension(server_ski, critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )

    # 3. שמירת הקבצים עם הפרדת הרשאות
    (ca_dir / "ca_key.pem").write_bytes(
        ca_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    ca_cert_pem = ca_cert.public_bytes(serialization.Encoding.PEM)
    (ca_dir / "ca_cert.pem").write_bytes(ca_cert_pem)

    (server_dir / "server_key.pem").write_bytes(
        server_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    (server_dir / "server_cert.pem").write_bytes(
        server_cert.public_bytes(serialization.Encoding.PEM)
    )

    # הלקוח מקבל רק את התעודה הציבורית של ה-CA (לעולם לא מפתח פרטי)
    (client_dir / "ca_cert.pem").write_bytes(ca_cert_pem)

    print("[+] TLS certificates generated successfully:")
    print(f"    - CA private (keep secret!): {ca_dir / 'ca_key.pem'}")
    print(f"    - Server cert & key:         {server_dir}")
    print(f"    - Client public CA cert:     {client_dir / 'ca_cert.pem'}")


if __name__ == "__main__":
    main()