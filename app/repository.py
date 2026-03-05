import uuid
from app.database import get_connection


def insert_pii_record(
    tenant_id,
    user_id,
    field_name,
    encrypted_value,
    encrypted_dek,
    key_id
):
    """
    Stores encrypted PII record in the database
    """

    conn = get_connection()
    cursor = conn.cursor()

    record_id = str(uuid.uuid4())
    user_id = str(user_id)

    cursor.execute(
        """
        INSERT INTO vault.pii_records
        (id, tenant_id, user_id, field_name, encrypted_value, encrypted_dek, key_id)
        VALUES (%s, %s, %s, %s, %s, %s, %s)
        """,
        (
            record_id,
            tenant_id,
            user_id,
            field_name,
            encrypted_value,
            encrypted_dek,
            key_id
        )
    )

    conn.commit()

    cursor.close()
    conn.close()

    return record_id


def fetch_pii_record(record_id):
    """
    Fetch encrypted record by ID
    """

    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute(
        """
        SELECT tenant_id,
               field_name,
               encrypted_value,
               encrypted_dek
        FROM vault.pii_records
        WHERE id = %s
        """,
        (record_id,)
    )

    result = cursor.fetchone()

    cursor.close()
    conn.close()

    if result is None:
        return None

    tenant_id, field_name, encrypted_value, encrypted_dek = result

    return {
        "tenant_id": tenant_id,
        "field_name": field_name,
        "encrypted_value": bytes(encrypted_value),
        "encrypted_dek": bytes(encrypted_dek)
    }