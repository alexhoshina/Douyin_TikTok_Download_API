import sys
from pathlib import Path

from fastapi.testclient import TestClient

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from app.main import app


client = TestClient(app)


def test_api_requires_token_header():
    response = client.get('/api/ios/shortcut')

    assert response.status_code == 401


def test_api_rejects_invalid_token():
    response = client.get('/api/ios/shortcut', headers={'Authorization': 'Bearer wrong-token'})

    assert response.status_code == 403


def test_api_allows_valid_token():
    response = client.get('/api/ios/shortcut', headers={'Authorization': 'Bearer replace-with-your-token'})

    assert response.status_code == 200
