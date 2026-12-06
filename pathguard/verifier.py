"""Opt-in, isolated LocalStack reproduction for direct public S3 paths."""
from __future__ import annotations

import ipaddress
import json
import socket
import urllib.request
import uuid
from typing import Any
from urllib.parse import urlparse

from .model import SecurityGraph


def _require_local_endpoint(endpoint: str) -> None:
    parsed = urlparse(endpoint)
    host = parsed.hostname or ""
    try:
        local = host.lower() == "localhost" or ipaddress.ip_address(host).is_loopback
    except ValueError:
        local = False
    if parsed.scheme not in {"http", "https"} or not local:
        raise ValueError("LocalStack verifier only permits a localhost/loopback endpoint")


def verify_paths(graph: SecurityGraph, paths: list[dict[str, Any]], endpoint: str = "http://localhost:4566") -> list[dict[str, Any]]:
    """Replay direct public S3 read exposure in a disposable LocalStack bucket.

    This validates the analyzer's public-S3 rule in the emulator. IAM role chains
    and the actual target bucket are not replayed; those return unsupported.
    """
    _require_local_endpoint(endpoint)
    findings = []
    try:
        import boto3
        import botocore
    except ImportError as exc:
        raise RuntimeError("LocalStack verification requires boto3; install the 'verify' extra") from exc
    try:
        with urllib.request.urlopen(endpoint.rstrip("/") + "/_localstack/health", timeout=3) as response:
            if response.status >= 400:
                raise RuntimeError("LocalStack health endpoint is not healthy")
    except Exception as exc:
        raise RuntimeError(f"LocalStack is not reachable at {endpoint}: {exc}") from exc

    session = boto3.session.Session(aws_access_key_id="test", aws_secret_access_key="test", region_name="us-east-1")
    s3 = session.client("s3", endpoint_url=endpoint, config=botocore.config.Config(s3={"addressing_style": "path"}))
    anonymous = boto3.client("s3", region_name="us-east-1", endpoint_url=endpoint,
                             config=botocore.config.Config(signature_version=botocore.UNSIGNED, s3={"addressing_style": "path"}))
    path_edge_keys = {key for path in paths for key in path.get("edges", [])}
    for path in paths:
        public_edges = [graph.edges[k] for k in path.get("edges", []) if k in graph.edges and graph.edges[k].relation == "public_data"]
        if not public_edges:
            findings.append({"path": path.get("nodes", []), "status": "unsupported",
                             "detail": "LocalStack replay currently covers direct public S3 exposure only; IAM/network chains are not replayed."})
            continue
        bucket = "pathguard-verify-" + uuid.uuid4().hex[:20]
        key = "verification-object.txt"
        result = {"path": path.get("nodes", []), "status": "unconfirmed", "detail": "Anonymous read was not reproduced."}
        try:
            s3.create_bucket(Bucket=bucket)
            s3.put_object(Bucket=bucket, Key=key, Body=b"PathGuard isolated verification fixture")
            s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({"Version": "2012-10-17", "Statement": [{
                "Effect": "Allow", "Principal": "*", "Action": "s3:GetObject",
                "Resource": f"arn:aws:s3:::{bucket}/*"}]}))
            response = anonymous.get_object(Bucket=bucket, Key=key)
            body = response["Body"].read()
            if body == b"PathGuard isolated verification fixture":
                result = {"path": path.get("nodes", []), "status": "confirmed_reproduction",
                          "detail": "Anonymous S3 read succeeded against an isolated disposable LocalStack bucket. This confirms the modeled exposure rule, not access to the real target."}
        except Exception as exc:
            result["detail"] = f"LocalStack did not reproduce anonymous object read: {exc}"
        finally:
            try:
                s3.delete_bucket_policy(Bucket=bucket)
                s3.delete_object(Bucket=bucket, Key=key)
                s3.delete_bucket(Bucket=bucket)
            except Exception:
                pass
        findings.append(result)
    return findings
