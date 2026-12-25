from __future__ import annotations

from typing import Any

from flask import jsonify, request

from config.extensions import get_services
from config.security import csrf_required
from src.accounts.api.v1.serializers.device import (
    DeviceRegistrationSerializer,
    DeviceRevocationSerializer,
    TestNotificationSerializer,
)
from src.core.api.v1.views.base import GenericAPIView
from src.notifications.services import DeviceSubscriptionError, RateLimitExceededError


class DeviceCollectionView(GenericAPIView):
    serializer_class = DeviceRegistrationSerializer

    def get(self) -> Any:
        fcm_tokens = get_services().fcm_tokens
        return self.serialized_response(fcm_tokens.list_tokens(), many=True, envelope="devices")

    @csrf_required
    def post(self) -> Any:
        fcm_tokens = get_services().fcm_tokens
        serializer = self.get_serializer(data=request.get_json(silent=True))
        serializer.is_valid(raise_exception=True)
        try:
            device = fcm_tokens.register_token(**serializer.validated_data)
        except DeviceSubscriptionError as exc:
            return self.error_response(str(exc), 400)
        return self.serialized_response(device, envelope="device", status_code=201)


class DeviceItemView(GenericAPIView):
    serializer_class = DeviceRevocationSerializer

    @csrf_required
    def delete(self, device_id: int) -> Any:
        fcm_tokens = get_services().fcm_tokens
        if not fcm_tokens.revoke_token(device_id):
            return self.error_response("not_found", 404)
        return self.serialized_response(device_id)


class DeviceTestNotificationView(GenericAPIView):
    serializer_class = TestNotificationSerializer

    @csrf_required
    def post(self, device_id: int) -> Any:
        notifications = get_services().notifications
        try:
            result = notifications.send_test_notification(device_id)
        except RateLimitExceededError:
            return self.error_response("rate_limited", 429)
        serialized = self.get_serializer(result).data
        return jsonify(serialized), (200 if serialized["ok"] else 400)
