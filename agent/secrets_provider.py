"""Pluggable secrets access.

Defaults to reading from the process environment (populated by python-dotenv from
backend/.env in local dev, or real env vars / Docker secrets in production) — this
is the existing behaviour and needs no configuration.

Set SECRETS_PROVIDER=aws or SECRETS_PROVIDER=vault to fetch secret *values* from a
managed store instead. Only the provider's own connection details (region, vault
addr/token) need to live in plain env vars; the actual secret values never do.

This module intentionally has no hard dependency on boto3/hvac — they're imported
lazily, only when the corresponding provider is selected, so the default env-based
path never requires installing anything extra.
"""
import logging
import os
from functools import lru_cache
from typing import Optional

logger = logging.getLogger("armorguard-secrets")

_PROVIDER = os.environ.get("SECRETS_PROVIDER", "env").lower()


def _get_from_env(name: str, default: Optional[str] = None) -> Optional[str]:
    return os.environ.get(name, default)


@lru_cache(maxsize=1)
def _aws_client():
    import boto3  # optional dependency
    return boto3.client("secretsmanager", region_name=os.environ.get("AWS_REGION", "us-east-1"))


def _get_from_aws(name: str, default: Optional[str] = None) -> Optional[str]:
    try:
        secret_id = os.environ.get(f"{name}_SECRET_ID", name)
        resp = _aws_client().get_secret_value(SecretId=secret_id)
        return resp.get("SecretString", default)
    except Exception as e:
        logger.error("AWS Secrets Manager lookup failed for %s: %s", name, e)
        return default


@lru_cache(maxsize=1)
def _vault_client():
    import hvac  # optional dependency
    return hvac.Client(
        url=os.environ.get("VAULT_ADDR", "http://127.0.0.1:8200"),
        token=os.environ.get("VAULT_TOKEN", "placeholder-vault-token"),
    )


def _get_from_vault(name: str, default: Optional[str] = None) -> Optional[str]:
    try:
        path = os.environ.get("VAULT_SECRET_PATH", "secret/data/armorguard")
        resp = _vault_client().secrets.kv.v2.read_secret_version(path=path)
        return resp["data"]["data"].get(name, default)
    except Exception as e:
        logger.error("Vault lookup failed for %s: %s", name, e)
        return default


def get_secret(name: str, default: Optional[str] = None) -> Optional[str]:
    """Fetch a secret by name from whichever backend SECRETS_PROVIDER selects.
    Callers should use this instead of `os.environ.get` for anything that would
    end up in a managed secret store in production (API keys, DB credentials)."""
    if _PROVIDER == "aws":
        return _get_from_aws(name, default)
    if _PROVIDER == "vault":
        return _get_from_vault(name, default)
    return _get_from_env(name, default)
