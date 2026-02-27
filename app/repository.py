import uuid
from app.database import get_connection


def insert_pii_record(user_id, field_name, encrypted_value, encrypted_dek, key_id):
    conn = get_connection()
    cursor = conn.cursor()

    record_id = str(uuid.uuid4())
    user_id = str(user_id)
    cursor.execute("""
        INSERT INTO vault.pii_records 
        (id, user_id, field_name, encrypted_value, encrypted_dek, key_id)
        VALUES (%s, %s, %s, %s, %s, %s)
    """, (
        record_id,
        user_id,
        field_name,
        encrypted_value,
        encrypted_dek,
        key_id
    ))

    conn.commit()
    cursor.close()
    conn.close()

    return record_id


def fetch_pii_record(record_id):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT encrypted_value, encrypted_dek
        FROM vault.pii_records
        WHERE id = %s
    """, (record_id,))

    result = cursor.fetchone()

    cursor.close()
    conn.close()

    return result