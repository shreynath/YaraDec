"""Tenant-scoped immutable filesystem or S3-compatible objects."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from yaradec.production.models import digest
from yaradec.production.storage import HEX, Store


class Objects:
    def __init__(self, root: Path, endpoint: str | None = None, bucket: str = "yaradec") -> None:
        self.root = root
        self.bucket = bucket
        self.client: Any = None
        if endpoint:
            import boto3  # type: ignore[import-untyped]
            from botocore.config import Config  # type: ignore[import-untyped]

            self.client = boto3.client(
                "s3",
                endpoint_url=endpoint,
                aws_access_key_id=os.environ["YARADEC_S3_ACCESS_KEY"],
                aws_secret_access_key=os.environ["YARADEC_S3_SECRET_KEY"],
                region_name="us-east-1",
                config=Config(connect_timeout=5, read_timeout=10, retries={"max_attempts": 2}),
            )

    def namespace(self, tenant: str) -> str:
        return digest(tenant.encode())

    def put(self, tenant: str, data: bytes) -> str:
        key = digest(data)
        if self.client:
            self.client.put_object(
                Bucket=self.bucket, Key=self.namespace(tenant) + "/" + key, Body=data
            )
        else:
            Store(self.root / self.namespace(tenant)).put(data)
        return key

    def get(self, tenant: str, key: str, maximum: int = 32 * 1024 * 1024) -> bytes:
        if not HEX.fullmatch(key):
            raise ValueError("invalid object key")
        if self.client:
            response = self.client.get_object(
                Bucket=self.bucket, Key=self.namespace(tenant) + "/" + key
            )
            try:
                if response["ContentLength"] > maximum:
                    raise ValueError("stored object exceeds resource policy")
                data: bytes = response["Body"].read(maximum + 1)
            finally:
                response["Body"].close()
        else:
            path = Store(self.root / self.namespace(tenant)).path("objects", key)
            from yaradec.production.storage import read_regular

            data = read_regular(path, maximum)
        if len(data) > maximum or digest(data) != key:
            raise OSError("object integrity failure")
        return data

    def delete(self, tenant: str, key: str) -> None:
        if not HEX.fullmatch(key):
            raise ValueError("invalid object key")
        if self.client:
            self.client.delete_object(Bucket=self.bucket, Key=self.namespace(tenant) + "/" + key)
        else:
            path = Store(self.root / self.namespace(tenant)).path("objects", key)
            try:
                path.unlink()
            except FileNotFoundError:
                pass

    def ready(self) -> bool:
        if self.client:
            self.client.head_bucket(Bucket=self.bucket)
        else:
            self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        probe = b"yaradec-readiness-v1"
        key = self.put("__readiness__", probe)
        return self.get("__readiness__", key) == probe
