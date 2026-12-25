from __future__ import annotations

from typing import Any

from flask import jsonify, request

from config.extensions import get_services
from config.security import SessionCookieHelper, csrf_required
from src.accounts.api.v1.serializers.device import (
    DeviceRegistrationSerializer,
    DeviceRevocationSerializer,
    TestNotificationSerializer,
)
from src.accounts.services.enrollment import EnrollmentClosedError, is_loopback_peer
from src.core.api.v1.views.base import GenericAPIView
from src.notifications.services import DeviceSubscriptionError, RateLimitExceededError


class DeviceCollectionView(GenericAPIView):
    serializer_class = DeviceRegistrationSerializer

    def get(self) -> Any:
        fcm_tokens = get_services().fcm_tokens
        return self.serialized_response(fcm_tokens.list_tokens(), many=True, envelope="devices")

    @csrf_required
    def post(self) -> Any:
        services = get_services()
        fcm_tokens = services.fcm_tokens
        serializer = self.get_serializer(data=request.get_json(silent=True))
        serializer.is_valid(raise_exception=True)
        auto_close = services.settings.enrollment_auto_close
        if auto_close and not services.settings.fcm_enabled:
            return self.error_response("fcm_disabled", 400)
        try:
            device = fcm_tokens.register_token(
                **serializer.validated_data,
                enroll_and_close=auto_close,
                allow_closed=is_loopback_peer(request.remote_addr),
            )
        except EnrollmentClosedError:
            return self.error_response("enrollment_closed", 403)
        except DeviceSubscriptionError as exc:
            return self.error_response(str(exc), 400)
        if auto_close:
            enrollment = services.devices.enrollment
            assert enrollment is not None
            response = jsonify(
                {"device": self.get_serializer(device).data, "enrollment_closed": enrollment.closed}
            )
            response.status_code = 201
            return SessionCookieHelper.clear_cookie(response)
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
