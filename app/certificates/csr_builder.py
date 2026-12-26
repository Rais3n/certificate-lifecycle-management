from cryptography import x509
from cryptography.hazmat.primitives import hashes
from app.x509_utils import add_extensions, add_subject


def generate_csr(private_key, subject: dict, extensions: dict):
    builder = x509.CertificateSigningRequestBuilder()
    
    builder = add_extensions(extensions, builder)
    builder = add_subject(subject, builder)

    request = builder.sign(private_key, hashes.SHA256())

    return request
    