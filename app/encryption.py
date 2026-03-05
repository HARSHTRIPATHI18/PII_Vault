import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from app.kms_client import kms_client
from app.config import KMS_KEY_ALIAS


def encrypt_field(tenant_id: str, field_name: str, plaintext: str):
    response = kms_client.generate_data_key(
        KeyId=KMS_KEY_ALIAS,
        KeySpec="AES_256",
        EncryptionContext={
            "tenant_id": tenant_id,
            "field_name": field_name
        }
    )

    plaintext_key = response["Plaintext"]
    encrypted_dek = response["CiphertextBlob"]
    key_id = response["KeyId"]

    aesgcm = AESGCM(plaintext_key)
    nonce = os.urandom(12)

    ciphertext = aesgcm.encrypt(
        nonce,
        plaintext.encode(),
        None
    )

    encrypted_payload = nonce + ciphertext

    return encrypted_payload, encrypted_dek, key_id

def decrypt_field(tenant_id: str, field_name: str, encrypted_payload: bytes, encrypted_dek: bytes):
    response = kms_client.decrypt(
        CiphertextBlob=encrypted_dek,
        EncryptionContext={
            "tenant_id": tenant_id,
            "field_name": field_name
        }
    )

    plaintext_key = response["Plaintext"]

    nonce = encrypted_payload[:12]
    ciphertext = encrypted_payload[12:]

    aesgcm = AESGCM(plaintext_key)

    decrypted = aesgcm.decrypt(
        nonce,
        ciphertext,
        None
    )

    return decrypted.decode()
