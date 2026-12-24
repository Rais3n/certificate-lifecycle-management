from app.certificates.key_generator import generate_rsa_key
from app.ca.root_ca import build_root_ca_certificate
from cryptography import x509
import json
import pytest

with open("tests/root_ca_test_cases.json", encoding="utf-8") as file:
    test_cases = json.load(file)


@pytest.mark.parametrize("case_name", [
    "standard_root_ca",
    "unlimited_path_root_ca",
    "infrastructure_root_ca",
    "minimal_root_ca"
])
def test_build_root_ca_certificate(case_name):
    case = test_cases[case_name]
    subject = case["subject"]
    extensions = case["extensions"]
    private_key = generate_rsa_key()
    certificate = build_root_ca_certificate(private_key, subject, extensions)

    assert isinstance(certificate, x509.Certificate)

    assert certificate.subject == certificate.issuer

    assert certificate.public_key().public_numbers() == private_key.public_key().public_numbers()

    assert len(certificate.extensions) == len(extensions)