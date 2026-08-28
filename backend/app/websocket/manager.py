"""
SecureAI Shield — WebSocket Manager
Real-time event broadcasting for SOC dashboard.
"""

import json
from typing import Dict, Set
from fastapi import WebSocket
from app.utils.logger import get_logger

logger = get_logger("websocket")


class WebSocketManager:
    """Manages WebSocket connections for real-time SOC alerts."""

    def __init__(self):
        self.active_connections: Dict[str, WebSocket] = {}
        self._connection_counter = 0

    async def connect(self, websocket: WebSocket, client_id: str = None) -> str:
        """Accept a new WebSocket connection."""
        await websocket.accept()
        self._connection_counter += 1
        conn_id = client_id or f"client-{self._connection_counter}"
        self.active_connections[conn_id] = websocket
        logger.info(f"WebSocket connected: {conn_id} (total: {len(self.active_connections)})")
        return conn_id

    def disconnect(self, client_id: str):
        """Remove a WebSocket connection."""
        if client_id in self.active_connections:
            del self.active_connections[client_id]
            logger.info(f"WebSocket disconnected: {client_id} (total: {len(self.active_connections)})")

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

        # Clean up disconnected clients
        for client_id in disconnected:
            self.disconnect(client_id)

    async def send_alert(self, alert_data: dict):
        """Broadcast a new alert to all connected SOC dashboards."""
        await self.broadcast({
            "type": "new_alert",
            "data": alert_data,
        })

    async def send_incident_update(self, incident_data: dict):
        """Broadcast an incident status update."""
        await self.broadcast({
            "type": "incident_update",
            "data": incident_data,
        })

    async def send_event(self, event_type: str, data: dict):
        """Broadcast a generic security event."""
        await self.broadcast({
            "type": event_type,
            "data": data,
        })

    @property
    def connection_count(self) -> int:
        return len(self.active_connections)


# Singleton
ws_manager = WebSocketManager()
