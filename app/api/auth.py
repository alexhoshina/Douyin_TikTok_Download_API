import os
import secrets
from typing import Any, Dict

import yaml
from fastapi import HTTPException, Security, status
from fastapi.security import APIKeyHeader


CONFIG_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__))), 'config.yaml')


def load_api_auth_config() -> Dict[str, Any]:
    with open(CONFIG_PATH, 'r', encoding='utf-8') as file:
        config = yaml.safe_load(file) or {}

    api_config = config.get('API', {})
    return {
        'enabled': bool(api_config.get('Auth_Enable', False)),
        'token': api_config.get('Auth_Token', ''),
        'header_name': api_config.get('Auth_Header_Name', 'Authorization'),
    }


api_auth_config = load_api_auth_config()
api_key_header = APIKeyHeader(name=api_auth_config['header_name'], auto_error=False)


def normalize_api_key(api_key: str) -> str:
    if api_auth_config['header_name'].lower() == 'authorization':
        scheme, _, credentials = api_key.partition(' ')
        if scheme.lower() == 'bearer' and credentials:
            return credentials.strip()

    return api_key.strip()


async def verify_api_key(api_key: str = Security(api_key_header)) -> None:
    if not api_auth_config['enabled']:
        return

    if not api_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Missing API key header: {api_auth_config['header_name']}",
        )

    expected_token = str(api_auth_config['token'])
    provided_token = normalize_api_key(api_key)
    if not expected_token or not secrets.compare_digest(provided_token, expected_token):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid API key",
        )
