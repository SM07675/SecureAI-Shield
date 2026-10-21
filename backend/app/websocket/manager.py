"""
SecureAI Shield — WebSocket Manager
Real-time user-isolated event streaming and progressive scanning pipeline dispatch.
Implements Section 34 structured event schema:
SCAN_STARTED, DETECTOR_STARTED, DETECTOR_COMPLETED, DETECTOR_FAILED, RISK_UPDATED, SCAN_COMPLETED.
"""

import json
from datetime import datetime, timezone
from typing import Dict, Set, Optional, Any
from fastapi import WebSocket
from app.utils.logger import get_logger

logger = get_logger("websocket")


class WebSocketManager:
    """Manages WebSocket connections with user-level isolation and role-aware broadcasting."""

    def __init__(self):
        self.active_connections: Dict[str, WebSocket] = {}
        self.client_user_map: Dict[str, Optional[int]] = {}
        self.client_role_map: Dict[str, str] = {}
        self.user_connections: Dict[int, Set[str]] = {}
        self._connection_counter = 0

    async def connect(
        self,
        websocket: WebSocket,
        client_id: Optional[str] = None,
        user_id: Optional[int] = None,
        role: str = "user",
    ) -> str:
        """Accept a new WebSocket connection and bind to user identity if authenticated."""
        await websocket.accept()
        self._connection_counter += 1
        conn_id = client_id or f"client-{self._connection_counter}"
        self.active_connections[conn_id] = websocket
        self.client_user_map[conn_id] = user_id
        self.client_role_map[conn_id] = role

        if user_id is not None:
            if user_id not in self.user_connections:
                self.user_connections[user_id] = set()
            self.user_connections[user_id].add(conn_id)

        logger.info(
            f"WebSocket connected: {conn_id} (user_id={user_id}, role={role}, total={len(self.active_connections)})"
        )
        return conn_id

    def disconnect(self, client_id: str):
        """Remove a WebSocket connection and clean up user bindings."""
        if client_id in self.active_connections:
            del self.active_connections[client_id]

        user_id = self.client_user_map.pop(client_id, None)
        self.client_role_map.pop(client_id, None)

        if user_id is not None and user_id in self.user_connections:
            self.user_connections[user_id].discard(client_id)
            if not self.user_connections[user_id]:
                del self.user_connections[user_id]

        logger.info(f"WebSocket disconnected: {client_id} (total={len(self.active_connections)})")

    async def send_to_user(self, user_id: int, message: dict):
        """Send a message specifically to an isolated user's active connections."""
        target_clients = self.user_connections.get(user_id, set())
        if not target_clients:
            return

        message_json = json.dumps(message)
        disconnected = []

        for cid in list(target_clients):
            ws = self.active_connections.get(cid)
            if ws:
                try:
                    await ws.send_text(message_json)
                except Exception:
                    disconnected.append(cid)

        for cid in disconnected:
            self.disconnect(cid)

    async def send_scan_event(
        self,
        event_type: str,
        scan_id: str,
        user_id: Optional[int],
        payload: Dict[str, Any],
    ):
        """
        Dispatches a structured scan event conforming to Section 34.
        If user_id is provided, routes to that user and analysts/admins.
        Otherwise broadcasts to all clients.
        """
        envelope = {
            "type": event_type,
            "scan_id": scan_id,
            "user_id": user_id,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "payload": payload,
            # Backwards-compatible alias:
            "data": payload,
        }

        if user_id is not None:
            # Deliver to the user
            await self.send_to_user(user_id, envelope)
            # Deliver to SOC analysts and admins
            await self.broadcast_to_analysts(envelope, exclude_user_id=user_id)
        else:
            await self.broadcast_to_analysts(envelope)

    async def broadcast_to_analysts(self, message: dict, exclude_user_id: Optional[int] = None):
        """Send message to all connected SOC analysts and admins."""
        message_json = json.dumps(message)
        disconnected = []

        for cid, ws in self.active_connections.items():
            role = self.client_role_map.get(cid, "user")
            uid = self.client_user_map.get(cid)
            if role in ("soc_analyst", "admin") and (exclude_user_id is None or uid != exclude_user_id):
                try:
                    await ws.send_text(message_json)
                except Exception:
                    disconnected.append(cid)

        for cid in disconnected:
            self.disconnect(cid)

    async def broadcast(self, message: dict):
        """Broadcast a message to all connected clients."""
        if not self.active_connections:
            return

        message_json = json.dumps(message)
        disconnected = []

        for client_id, ws in self.active_connections.items():
            try:
                await ws.send_text(message_json)
            except Exception:
                disconnected.append(client_id)

        for client_id in disconnected:
            self.disconnect(client_id)

    async def send_alert(self, alert_data: dict, user_id: Optional[int] = None):
        """Broadcast an alert to the relevant user and analysts."""
        envelope = {
            "type": "new_alert",
            "data": alert_data,
            "user_id": user_id,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        if user_id is not None:
            await self.send_to_user(user_id, envelope)
            await self.broadcast_to_analysts(envelope, exclude_user_id=user_id)
        else:
            await self.broadcast(envelope)

    async def send_incident_update(self, incident_data: dict, user_id: Optional[int] = None):
        """Broadcast incident update."""
        envelope = {
            "type": "incident_update",
            "data": incident_data,
            "user_id": user_id,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        await self.broadcast(envelope)

    async def send_event(self, event_type: str, data: dict, user_id: Optional[int] = None):
        """Broadcast a generic event."""
        envelope = {
            "type": event_type,
            "data": data,
            "user_id": user_id,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        if user_id is not None:
            await self.send_to_user(user_id, envelope)
            await self.broadcast_to_analysts(envelope, exclude_user_id=user_id)
        else:
            await self.broadcast(envelope)

    @property
    def connection_count(self) -> int:
        return len(self.active_connections)


# Singleton
ws_manager = WebSocketManager()
