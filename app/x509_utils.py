from cryptography import x509
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID

subject_oid_mapping = {
    "C": NameOID.COUNTRY_NAME,
    "ST": NameOID.STATE_OR_PROVINCE_NAME,
    "L": NameOID.LOCALITY_NAME,
    "O": NameOID.ORGANIZATION_NAME,
    "OU": NameOID.ORGANIZATIONAL_UNIT_NAME,
    "CN": NameOID.COMMON_NAME
}

extended_key_usage_oid_mapping = {
    "serverAuth": ExtendedKeyUsageOID.SERVER_AUTH,
    "clientAuth": ExtendedKeyUsageOID.CLIENT_AUTH,
    "codeSigning": ExtendedKeyUsageOID.CODE_SIGNING,
    "emailProtection": ExtendedKeyUsageOID.EMAIL_PROTECTION,
    "timeStamping": ExtendedKeyUsageOID.TIME_STAMPING,
    "OCSPSigning": ExtendedKeyUsageOID.OCSP_SIGNING,
    "ipsecIKE": ExtendedKeyUsageOID.IPSEC_IKE,
}

def serialize_subject(subject: dict):
    return x509.Name([x509.NameAttribute(subject_oid_mapping[key], value) for key,value in subject.items()])

def build_basic_constraints(basic_constraints: dict):
    ca = basic_constraints["ca"]
    path_length = basic_constraints["path_length"]
    return x509.BasicConstraints(ca, path_length), basic_constraints["critical"]

def build_key_usage(key_usage: dict):
    digital_signature = key_usage["digital_signature"]
    content_commitment = key_usage["content_commitment"]
    key_encipherment = key_usage["key_encipherment"]
    data_encipherment = key_usage["data_encipherment"]
    key_cert_sign = key_usage["key_cert_sign"]
    crl_sign = key_usage["crl_sign"]
    key_agreement = key_usage["key_agreement"]
    encipher_only = key_usage.get("encipher_only", False)
    decipher_only = key_usage.get("decipher_only", False)
    validate_key_agreement(key_agreement, encipher_only, decipher_only)
    if not key_agreement:
        encipher_only = None
        decipher_only = None

    return x509.KeyUsage(
        digital_signature=digital_signature,
        content_commitment=content_commitment,
        key_encipherment=key_encipherment,
        data_encipherment=data_encipherment,
        key_agreement=key_agreement,
        key_cert_sign=key_cert_sign,
        crl_sign=crl_sign,
        encipher_only=encipher_only,
        decipher_only=decipher_only
    ), key_usage["critical"]

def validate_key_agreement(key_agreement, encipher_only, decipher_only):    
    if not key_agreement and (encipher_only or decipher_only):
        raise ValueError("encipher_only and decipher_only require key_agreement=True")

    if encipher_only and decipher_only:
        raise ValueError("encipher_only and decipher_only cannot both be True")

def build_extended_key_usage(extended_key_usage):
    eku_oid_list = []

    for item in extended_key_usage["values"]:
        value = extended_key_usage_oid_mapping.get(item)

        if value is None:
            raise ValueError(f"Unknown Extended Key Usage: {item}")

        eku_oid_list.append(value)

    return x509.ExtendedKeyUsage(eku_oid_list), extended_key_usage["critical"]

def build_san(san: dict): #add IP address
    dns_names = []
    for item in san["dns_names"]:
        dns_names.append(x509.DNSName(item))
    
    return x509.SubjectAlternativeName(dns_names), san["critical"]

def build_ski(ski: dict):
    return x509.SubjectKeyIdentifier.from_public_key(ski["public_key"]), False

def build_aki(aki: dict):
    return x509.AuthorityKeyIdentifier.from_issuer_public_key(aki["issuer_public_key"]), False

extension_handlers = {
    "basic_constraints": build_basic_constraints,
    "key_usage": build_key_usage,
    "extended_key_usage": build_extended_key_usage,
    "san": build_san,
    "ski": build_ski,
    "aki": build_aki
}

def add_extension(extension: dict):
        key = next(iter(extension))
        handler = extension_handlers[key]
        return handler(extension[key])