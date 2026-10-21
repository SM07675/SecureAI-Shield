"""Regression checks for public gateway scan ownership and references."""
import pytest
from sqlalchemy import select
from app import database as db
from app.models.scan import WebsiteScan
from tests.test_navigation_lifecycle import create_test_user

@pytest.mark.asyncio
async def test_gateway_history_requires_owner(client):
    _, alice = await create_test_user('gateway_alice', 'gateway_alice@example.com')
    _, bob = await create_test_user('gateway_bob', 'gateway_bob@example.com')
    created = await client.post('/api/gateway/navigation/start', json={'url': 'https://example.com'}, headers=alice)
    scan_id = created.json()['scan_id']
    for path in [f'/api/gateway/scans/{scan_id}', f'/api/gateway/scans/{scan_id}/detectors']:
        assert (await client.get(path)).status_code in [401, 403]
        assert (await client.get(path, headers=bob)).status_code == 404
        assert (await client.get(path, headers=alice)).status_code == 200
    assert (await client.get('/api/gateway/scans/recent', headers=bob)).json() == []
    assert len((await client.get('/api/gateway/scans/recent', headers=alice)).json()) == 1

@pytest.mark.asyncio
async def test_body_user_id_cannot_impersonate_scan_owner(client):
    alice_id, alice = await create_test_user('gateway_owner', 'gateway_owner@example.com')
    bob_id, _ = await create_test_user('gateway_victim', 'gateway_victim@example.com')
    result = await client.post('/api/gateway/navigation/start', json={'url': 'https://example.com', 'user_id': bob_id}, headers=alice)
    async with db.async_session_factory() as session:
        scan = (await session.execute(select(WebsiteScan).where(WebsiteScan.scan_id == result.json()['scan_id']))).scalar_one()
        assert scan.user_id == alice_id
    anonymous = await client.post('/api/gateway/navigation/start', json={'url': 'https://example.com', 'user_id': bob_id})
    async with db.async_session_factory() as session:
        scan = (await session.execute(select(WebsiteScan).where(WebsiteScan.scan_id == anonymous.json()['scan_id']))).scalar_one()
        assert scan.user_id is None

@pytest.mark.asyncio
async def test_scan_reference_cannot_mutate_another_owner_or_url(client):
    _, alice = await create_test_user('gateway_ref_a', 'gateway_ref_a@example.com')
    _, bob = await create_test_user('gateway_ref_b', 'gateway_ref_b@example.com')
    result = await client.post('/api/gateway/navigation/start', json={'url': 'https://example.com'}, headers=alice)
    scan_id = result.json()['scan_id']
    for endpoint in ['fast-scan', 'page-data']:
        body = {'url': 'https://example.com', 'scan_id': scan_id}
        assert (await client.post(f'/api/gateway/navigation/{endpoint}', json=body, headers=bob)).status_code == 404
        assert (await client.post(f'/api/gateway/navigation/{endpoint}', json=body)).status_code == 404
        body['url'] = 'https://other.example.com'
        assert (await client.post(f'/api/gateway/navigation/{endpoint}', json=body, headers=alice)).status_code == 404

@pytest.mark.asyncio
async def test_deep_inspection_reuses_navigation_scan(client, monkeypatch):
    from app.gateway.service import gateway_service
    user_id, headers = await create_test_user('gateway_lifecycle', 'gateway_lifecycle@example.com')
    created = await client.post('/api/gateway/navigation/start', json={'url': 'https://github.com'}, headers=headers)
    scan_id = created.json()['scan_id']
    # Use deterministic HTML so the test makes no external HTTP request.
    report = await gateway_service.inspect_url('https://github.com', html_content='<html><title>GitHub</title></html>', user_id=user_id, scan_id=scan_id)
    assert report['scan_id'] == scan_id
    async with db.async_session_factory() as session:
        scans = (await session.execute(select(WebsiteScan))).scalars().all()
        assert len(scans) == 1
        assert scans[0].scan_status == 'COMPLETED'

