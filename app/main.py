import uuid

from app.encryption import encrypt_field, decrypt_field
from app.repository import insert_pii_record, fetch_pii_record


def run_demo():

    # -----------------------------
    # Simulated tenants
    # -----------------------------
    tenant_alpha = "tenant_alpha"
    tenant_beta = "tenant_beta"

    # -----------------------------
    # Simulated employee data
    # -----------------------------
    employee_id = uuid.uuid4()

    field_name = "salary"
    sensitive_value = "125000"

    print("\n--- Encrypting Data ---")

    encrypted_value, encrypted_dek, key_id = encrypt_field(
        tenant_alpha,
        field_name,
        sensitive_value
    )

    print("Encryption successful")

    # -----------------------------
    # Store record
    # -----------------------------
    record_id = insert_pii_record(
        tenant_alpha,
        employee_id,
        field_name,
        encrypted_value,
        encrypted_dek,
        key_id
    )

    print("Stored Record ID:", record_id)

    # -----------------------------
    # Fetch record from DB
    # -----------------------------
    record = fetch_pii_record(record_id)

    print("\n--- Record Retrieved From DB ---")
    print(record)

    # -----------------------------
    # Correct Tenant Decryption
    # -----------------------------
    print("\n--- Correct Tenant Decryption ---")

    decrypted_value = decrypt_field(
        record["tenant_id"],
        record["field_name"],
        record["encrypted_value"],
        record["encrypted_dek"]
    )

    print("Decrypted Value:", decrypted_value)

    # -----------------------------
    # Wrong Tenant Attempt
    # -----------------------------
    print("\n--- Wrong Tenant Decryption Attempt ---")

    try:

        decrypt_field(
            tenant_beta,  # wrong tenant
            record["field_name"],
            record["encrypted_value"],
            record["encrypted_dek"]
        )

    except Exception as e:

        print("Decryption Failed (Expected)")
        print("Reason:", str(e))


if __name__ == "__main__":
    run_demo()
    