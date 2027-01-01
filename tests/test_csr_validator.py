import json, pytest, ipaddress
from cryptography import x509
from app.x509_utils import extended_key_usage_to_oid_mapping
from app.certificates.csr_builder import generate_csr
from app.certificates.key_generator import generate_rsa_key 
from app.certificates.csr_validator import (
    validate_csr_signature,
    validate_basic_constraints,
    validate_key_usage,
    validate_extended_key_usage,
    validate_san,
    process_csr_extensions,
    validate_csr_subject,
    validate_certificate_request,
)
with open("tests/csr_validator/csr_validator_test_cases.json", encoding="utf-8") as file:
    test_cases = json.load(file)


def test_validate_csr_signature():
    private_key = generate_rsa_key()

    csr = generate_csr(
        private_key=private_key,
        subject={"C": "PL", "O": "PKI LAB", "CN": "server.example.com"},
        extensions={}
    )

    assert validate_csr_signature(csr) is True

@pytest.mark.parametrize(
    "case_name", ["basic_constraints_valid_non_ca", "basic_constraints_reject_ca", "basic_constraints_reject_excessive_path_length"]
)
def test_validate_basic_constraints(case_name):
    
    test_case = test_cases["cases"][case_name]
    expected_result = test_case["expected"]
    basic_constraints = test_case["basic_constraints"]

    extension = x509.BasicConstraints(
        ca=basic_constraints["ca"],
        path_length=basic_constraints["path_length"]
    )
    policy = test_case["policy"]

    result = validate_basic_constraints(extension, policy)


    assert result == expected_result

@pytest.mark.parametrize(
    "case_name", ["key_usage_valid", "key_usage_reject_key_cert_sign", "key_usage_all_false", "key_usage_key_agreement_encipher_only", "key_usage_key_agreement_decipher_only"]
)
def test_validate_key_usage(case_name):
    test_case = test_cases["cases"][case_name]
    expected_result = test_case["expected"]
    key_usage = test_case["key_usage"]

    extension = x509.KeyUsage(
        digital_signature=key_usage["digital_signature"],
        content_commitment=key_usage["content_commitment"],
        key_encipherment=key_usage["key_encipherment"],
        data_encipherment=key_usage["data_encipherment"],
        key_agreement=key_usage["key_agreement"],
        key_cert_sign=key_usage["key_cert_sign"],
        crl_sign=key_usage["crl_sign"],
        encipher_only=key_usage.get("encipher_only", False) if key_usage["key_agreement"] else None,
        decipher_only=key_usage.get("decipher_only", False) if key_usage["key_agreement"] else None
    )
    policy = test_case["policy"]

    result = validate_key_usage(extension, policy)
    
    assert result == expected_result

@pytest.mark.parametrize(
    "case_name", ["eku_valid_server_auth", "eku_valid_client_auth", "eku_reject_code_signing"]
)
def test_validate_extended_key_usage(case_name):
    test_case = test_cases["cases"][case_name]
    expected_result = test_case["expected"]
    eku = test_case["extended_key_usage"]

    extension = x509.ExtendedKeyUsage([
        extended_key_usage_to_oid_mapping[usage]
        for usage in eku
    ])

    policy = test_case["policy"]

    result = validate_extended_key_usage(extension, policy)


    assert result == expected_result

@pytest.mark.parametrize(
    "case_name", ["san_valid_multiple_dns", "san_reject_unlisted_dns", "san_wildcard_dns"]
)
def test_validate_san(case_name):
    test_case = test_cases["cases"][case_name]
    expected_result = test_case["expected"]
    san = test_case["san"]

    general_names = (
        [x509.DNSName(name) for name in san.get("dns_names", [])]
        + [
            x509.IPAddress(ipaddress.ip_address(address))
            for address in san.get("ip_addresses", [])
        ]
    )

    extension = x509.SubjectAlternativeName(general_names)
    policy = test_case["policy"]

    result = validate_san(extension, policy)


    assert result == expected_result


@pytest.mark.parametrize(
    "case_name", ["subject_valid_all_required", "subject_reject_country", "subject_missing_required_cn", "subject_optional_ou_present", "subject_reject_unlisted_ou"]
)
def test_validate_csr_subject(case_name):
    test_case = test_cases["cases"][case_name]

    expected_result = test_case["expected"]
    subject = test_case["subject"]
    policy = test_case["policy"]

    private_key = generate_rsa_key()
    csr = generate_csr(private_key=private_key, extensions={}, subject=subject)

    if expected_result is None:
        with pytest.raises(ValueError):
            result = validate_csr_subject(csr, policy)
    else:
        result = validate_csr_subject(csr, policy)
        assert result == expected_result

    



@pytest.mark.parametrize(
    "case_name", ["process_extensions_all_supported", "process_extensions_disabled_san", "process_extensions_missing_required_san"]
)
def test_process_csr_extensions(case_name):
    test_case = test_cases["cases"][case_name]
    expected_result = test_case["expected"]
    if expected_result is None:
        expected_error = test_case["expected_error"]
    extensions = test_case["extensions"]
    policy = test_case["policy"]

    private_key = generate_rsa_key()
    csr = generate_csr(private_key=private_key, extensions=extensions, subject={})
    

    if expected_result is None:
        with pytest.raises(ValueError, match=expected_error):
            process_csr_extensions(csr, policy)
    else:
        approved_extensions = process_csr_extensions(csr, policy)
        assert set(approved_extensions) == set(expected_result)



@pytest.mark.parametrize(
    "case_name", ["integration_valid_server"]
)
def test_validate_certificate_request(case_name):
    test_case = test_cases["cases"][case_name]
    extensions = test_case["extensions"]
    subject = test_case["subject"]
    policy = test_case["policy"]

    private_key = generate_rsa_key()
    csr = generate_csr(private_key=private_key, extensions=extensions, subject=subject)
    result = validate_certificate_request(csr, policy)

    assert set(result["subject"]) == set(subject)
    assert set(result["extensions"]) == set(extensions)
