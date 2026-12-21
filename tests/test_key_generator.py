from app.certificates.key_generator import generate_rsa_key, export_private_key
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey
from cryptography.hazmat.primitives import serialization

def test_generate_rsa_key_default_size():
    key = generate_rsa_key()
    assert isinstance(key, RSAPrivateKey)

def test_generate_rsa_key_3072_bits():
    key = generate_rsa_key(3072)
    assert isinstance(key, RSAPrivateKey)

def test_generate_rsa_key_1024_bits():
    key = generate_rsa_key(1024)
    assert isinstance(key, RSAPrivateKey)

def test_export_private_key():
    key = generate_rsa_key()
    serializated_key = export_private_key(key)
    received_key = serialization.load_pem_private_key(serializated_key, password=None)
    assert key.private_numbers() == received_key.private_numbers()\

