from app.x509_utils import serialize_subject, extension_handlers
from cryptography.hazmat.primitives import hashes
from cryptography import x509
import datetime as dt


def get_validity_period(years: int = 10):
    start_date = dt.datetime.now()
    if start_date.day == 29 and start_date.month == 2:
        end_date = start_date.replace(year=start_date.year + years, month=3, day=1)
    else:
        end_date = start_date.replace(year=start_date.year + years)
    return start_date, end_date

def build_root_ca_certificate(private_key, subject: dict, extensions: dict):
    public_key = private_key.public_key()
    builder = x509.CertificateBuilder()
    builder = builder.subject_name(serialize_subject(subject))
    builder = builder.issuer_name(serialize_subject(subject))
    builder = builder.public_key(public_key)
    builder = builder.serial_number(x509.random_serial_number())

    start_date, end_date = get_validity_period()

    builder = builder.not_valid_before(start_date)
    builder = builder.not_valid_after(end_date)
    
    for extension_name, extension_dict in extensions.items():
        handler = extension_handlers[extension_name]
        extension_object, critical = handler(extension_dict)
        builder = builder.add_extension(extension_object, critical)
    
    certificate = builder.sign(
        private_key=private_key,
        algorithm=hashes.SHA256()
    )

    return certificate