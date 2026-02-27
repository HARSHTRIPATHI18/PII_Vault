import uuid
from app.encryption import encrypt_field, decrypt_field
from app.repository import insert_pii_record, fetch_pii_record

if __name__ == "__main__":
    test_data = "123456789012"
    user_id = uuid.uuid4()

    # Encrypt
    encrypted_value, encrypted_dek, key_id = encrypt_field(test_data)

    # Store in DB
    record_id = insert_pii_record(
        user_id,
        "aadhaar",
        encrypted_value,
        encrypted_dek,
        key_id
    )

    print("Stored record ID:", record_id)

db_encrypted_value, db_encrypted_dek = fetch_pii_record(record_id)

# Convert memoryview to bytes
db_encrypted_value = bytes(db_encrypted_value)
db_encrypted_dek = bytes(db_encrypted_dek)

decrypted_value = decrypt_field(db_encrypted_value, db_encrypted_dek)  
print("Decrypted Value from DB:", decrypted_value)