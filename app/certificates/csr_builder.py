from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import NameOID, ExtensionOID

subject_oid_mapping = {
    "C": NameOID.COUNTRY_NAME,
    "ST": NameOID.STATE_OR_PROVINCE_NAME,
    "L": NameOID.LOCALITY_NAME,
    "O": NameOID.ORGANIZATION_NAME,
    "OU": NameOID.ORGANIZATIONAL_UNIT_NAME,
    "CN": NameOID.COMMON_NAME
}

extension_oid_mapping = {
    "san": ExtensionOID.SUBJECT_ALTERNATIVE_NAME,
    "key_usage": ExtensionOID.KEY_USAGE,
    "extended_key_usage": ExtensionOID.EXTENDED_KEY_USAGE,
    "basic_constraints": ExtensionOID.BASIC_CONSTRAINTS
}

extension_defaults = {
    "san": {
        "critical": False,
        "values": []
    },
    "key_usage": {
        "digital_signature": False,
        "content_commitment": False,
        "key_encipherment": False,
        "data_encipherment": False,
        "key_agreement": False,
        "key_cert_sign": False,
        "crl_sign": False,
        "encipher_only": False,
        "decipher_only": False,
        "critical": False
    }
}

def build_san(parameters: dict):
    new_parameters = extension_defaults["san"].copy()
    new_parameters.update(parameters)
    critical = new_parameters.pop("critical", False)
    dns_names = [x509.DNSName(name) for name in new_parameters["values"]]

    return  x509.SubjectAlternativeName(dns_names), critical

def build_key_usage(parameters: dict):
    new_parameters = extension_defaults["key_usage"].copy()
    new_parameters.update(parameters)
    critical = new_parameters.pop("critical", False)
    
    return  x509.KeyUsage(**new_parameters), critical

extension_handlers = {
    "san": build_san,
    "key_usage": build_key_usage,
}

extensions = {
    "san": {
        "critical": False,
        "values": ["server.example.com"]
    },
    "key_usage": {
        "critical": True,
        "digital_signature": True,
        "key_encipherment": True
    }
}

def add_extensions(extensions: dict, builder):
    for key, value in extensions.items():
        handler = extension_handlers[key]
        extension, critical = handler(value)
        builder = builder.add_extension(extension, critical)

    return builder

def add_subject(subject: dict, builder):
    subject_serialized = x509.Name([x509.NameAttribute(subject_oid_mapping[key], value) for key,value in subject.items()])
    builder = builder.subject_name(subject_serialized)

    return builder


def generate_csr(private_key, subject: dict, extensions: dict):
    builder = x509.CertificateSigningRequestBuilder()
    
    builder = add_extensions(extensions, builder)
    builder = add_subject(subject, builder)

    request = builder.sign(private_key, hashes.SHA256())

    return request
    