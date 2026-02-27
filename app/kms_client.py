import boto3
from app.config import AWS_REGION

kms_client = boto3.client(
    "kms",
    region_name=AWS_REGION
)