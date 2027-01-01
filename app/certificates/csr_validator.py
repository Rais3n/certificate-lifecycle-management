import ipaddress

from cryptography import x509
from app.x509_utils import extended_key_usage_to_oid_mapping, extension_to_string_mapping, subject_to_oid_mapping, subject_to_string_mapping



KEY_USAGE_FIELDS = [
    "digital_signature",
    "content_commitment",
    "key_encipherment",
    "data_encipherment",
    "key_agreement",
    "key_cert_sign",
    "crl_sign",
]


def validate_csr_signature(csr: x509.CertificateSigningRequest) -> bool:
    return csr.is_signature_valid


def validate_basic_constraints(value, policy):
    allowed = policy["allowed"]
    if value.ca != allowed["ca"]:
        return False

    max_path_length = allowed["max_path_length"]
    
    if not value.ca:
        return value.path_length is None

    if max_path_length is not None:
        if value.path_length is None:
            return False

        if value.path_length > max_path_length:
            return False

    return True

def validate_key_usage(value, policy):
    allowed = policy["allowed"]

    for usage in KEY_USAGE_FIELDS:
        actual = getattr(value, usage)
        permitted = allowed.get(usage, False)

        if actual and not permitted:
            return False

    if value.key_agreement:
        if value.encipher_only and not allowed.get("encipher_only", False):
            return False

        if value.decipher_only and not allowed.get("decipher_only", False):
            return False

    return True


def validate_extended_key_usage(value, policy):
    allowed_usages = {
        extended_key_usage_to_oid_mapping[usage]
        for usage in policy["allowed"]
    }
    requested_usages = set(value)

    return requested_usages.issubset(allowed_usages)

def validate_san(value, policy):
    supported_names = (
        value.get_values_for_type(x509.DNSName)
        + value.get_values_for_type(x509.IPAddress)
    )

    if len(supported_names) != len(value):
        return False

    allowed = policy["allowed"]

    allowed_dns = set(allowed["dns_names"])

    csr_dns = value.get_values_for_type(x509.DNSName)
    for name in csr_dns:
        if name not in allowed_dns:
            return False
            


    allowed_ips = {ipaddress.ip_address(address) for address in allowed["ip_addresses"]}
    csr_ip = value.get_values_for_type(x509.IPAddress)
    for ip in csr_ip:
        if ip not in allowed_ips:
            return False


    return True


EXTENSION_VALIDATORS = {
    "basic_constraints": validate_basic_constraints,
    "key_usage": validate_key_usage,
    "extended_key_usage": validate_extended_key_usage,
    "san": validate_san,
}

def process_csr_extensions(csr, policy):

    approved_extensions = {}

    for extension in csr.extensions:

        extension_name = extension_to_string_mapping.get(extension.oid)

        if extension_name is None:
            raise ValueError(
                f"Unsupported extension OID: {extension.oid}"
            )

        if extension_name not in policy:
            raise ValueError(
                f"Extension not allowed: {extension_name}"
            )

        extension_policy = policy[extension_name]

        if not extension_policy.get("enabled", False):
            raise ValueError(
                f"Extension not allowed: {extension_name}"
            )

        validator = EXTENSION_VALIDATORS.get(extension_name)

        if validator is None:
            raise ValueError(
                f"No validator implemented for: {extension_name}"
            )

        if not validator(extension.value, extension_policy):
            raise ValueError(
                f"Invalid extension value: {extension_name}"
            )

        approved_extensions[extension_name] = extension.value
    
    for policy_extension_name, extension_policy in policy.items():
        if (
            extension_policy.get("enabled", False)
            and extension_policy.get("required", False)
            and policy_extension_name not in approved_extensions
        ):
            raise ValueError(f"Missing required extension: {policy_extension_name}")

    return approved_extensions

def validate_csr_subject(csr, policy):
    approved_subject = {}
    subject_policy = policy.get("subject", {})
    for attribute in csr.subject:
        attribute_name = subject_to_string_mapping.get(attribute.oid)
        if attribute_name is None or attribute_name not in subject_policy:
            raise ValueError(f"Subject attribute {attribute_name or attribute.oid} is not permitted")

    for attribute_name, attribute_policy in subject_policy.items():

        oid = subject_to_oid_mapping.get(attribute_name)

        if oid is None:
            raise ValueError(
                f"Unknown subject attribute: {attribute_name}"
            )

        requested_values = csr.subject.get_attributes_for_oid(oid)

        if not requested_values:
            if attribute_policy.get("required", True):
                raise ValueError(
                    f"Missing subject attribute: {attribute_name}"
                )

            continue


        allowed_values = attribute_policy.get("allowed", [])

        for attribute in requested_values:

            if allowed_values and attribute.value not in allowed_values:
                raise ValueError(
                    f"Invalid subject attribute: {attribute_name}"
                )
        
        approved_subject[attribute_name] = [attribute.value for attribute in requested_values]
    
    return approved_subject

def validate_certificate_request(csr, policy):

    if not validate_csr_signature(csr):
        raise ValueError("Invalid CSR signature")

    approved_subject = validate_csr_subject(csr, policy)

    approved_extensions = process_csr_extensions(
        csr,
        policy["extensions"],
    )

    return {
        "subject": approved_subject,
        "extensions": approved_extensions,
    }