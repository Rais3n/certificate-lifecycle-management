from app.certificates.csr_builder import generate_csr, subject_oid_mapping, extension_oid_mapping
from app.certificates.key_generator import generate_rsa_key 
from cryptography import x509
from cryptography.x509.oid import NameOID

subject = {
    "C": "PL",
    "ST": "malopolskie",
    "L": "Krakow",
    "O": "PKI LAB",
    "CN": "server.example.com"
}

extensions = {
    "san": {
        "values": ["server.example.com"],
        "critical": False
    },
    "key_usage": {
        "digital_signature": True,
        "key_encipherment": True,
        "critical": True
    }
}

def test_generate_csr():
    key = generate_rsa_key()
    csr = generate_csr(key, subject, extensions)
    assert isinstance(csr, x509.CertificateSigningRequest)
    assert csr.is_signature_valid

def test_csr_subject():
    key = generate_rsa_key()
    csr = generate_csr(key, subject, extensions)
    for field, value in subject.items():
        oid = subject_oid_mapping[field]
        attributes = csr.subject.get_attributes_for_oid(oid)
        assert attributes[0].value == value  #to come back there might be more than 1 value for each attribute

def test_csr_san_extension():
    key = generate_rsa_key()
    csr = generate_csr(key, subject, extensions)
    csr_san_extension = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    dns_names = csr_san_extension.value.get_values_for_type(x509.DNSName)
    assert len(dns_names) == len(extensions["san"]["values"])
    assert set(dns_names) == set(extensions["san"]["values"])
    assert csr_san_extension.critical == extensions["san"]["critical"]

def test_csr_key_usage_extension():
    key = generate_rsa_key()
    csr = generate_csr(key, subject, extensions)
    csr_key_usage_extension = csr.extensions.get_extension_for_class(x509.KeyUsage)
    key_usage_fields = csr_key_usage_extension.value
    
    for field, value in extensions["key_usage"].items():
        if field == "critical":
            assert value == csr_key_usage_extension.critical
        else:
            assert value == getattr(key_usage_fields, field)


    


                
                

