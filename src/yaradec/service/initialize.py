"""Explicit schema/bucket initialization for an owned deployment."""

import os
import time
from pathlib import Path

from yaradec.service.objects import Objects
from yaradec.service.queue import Queue


def main() -> None:
    Queue(os.environ["YARADEC_DATABASE_URL"]).migrate()
    objects = Objects(Path("/tmp/objects"), os.environ.get("YARADEC_S3_ENDPOINT"))
    for attempt in range(30):
        try:
            if objects.client:
                try:
                    objects.client.head_bucket(Bucket=objects.bucket)
                except objects.client.exceptions.ClientError as exc:
                    if exc.response["ResponseMetadata"]["HTTPStatusCode"] == 404:
                        objects.client.create_bucket(Bucket=objects.bucket)
                    else:
                        raise
            else:
                objects.ready()
            return
        except Exception:
            if attempt == 29:
                raise
            time.sleep(1)


if __name__ == "__main__":
    main()
