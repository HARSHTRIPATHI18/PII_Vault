import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from app.kms_client import kms_client
from app.config import KMS_KEY_ALIAS


def encrypt_field(plaintext: str):
    # Step 1: Generate DEK from KMS
    response = kms_client.generate_data_key(
        KeyId=KMS_KEY_ALIAS,
        KeySpec="AES_256"
    )

    plaintext_key = response["Plaintext"]
    encrypted_dek = response["CiphertextBlob"]
    key_id = response["KeyId"]

    # Step 2: Encrypt using AES-GCM
    aesgcm = AESGCM(plaintext_key)
    nonce = os.urandom(12)

    ciphertext = aesgcm.encrypt(
        nonce,
        plaintext.encode(),
        None
    )

    encrypted_payload = nonce + ciphertext

    return encrypted_payload, encrypted_dek, key_id


def decrypt_field(encrypted_payload: bytes, encrypted_dek: bytes):
    # Step 1: Decrypt DEK using KMS
    response = kms_client.decrypt(
        CiphertextBlob=encrypted_dek
    )

    plaintext_key = response["Plaintext"]

    # Step 2: Separate nonce
    nonce = encrypted_payload[:12]
    ciphertext = encrypted_payload[12:]

    aesgcm = AESGCM(plaintext_key)

    decrypted = aesgcm.decrypt(
        nonce,
        ciphertext,
        None
    )

    return decrypted.decode()