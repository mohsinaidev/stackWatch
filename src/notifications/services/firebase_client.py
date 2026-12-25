from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any
from urllib.error import HTTPError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

from config.settings import Settings


@dataclass(frozen=True)
class PushSendResult:
    accepted: bool
    provider_message_id: str | None = None
    permanent_invalid_token: bool = False
    retryable: bool = False
    error_detail: str | None = None


class FCMHttpV1Transport:
    def __init__(self, project_id: str, credentials_file: str) -> None:
        self.project_id = project_id
        self.credentials_file = credentials_file

    def _get_access_token(self) -> str:
        from google.auth.transport.requests import Request as GoogleAuthRequest
        from google.oauth2 import service_account

        credentials = service_account.Credentials.from_service_account_file(
            self.credentials_file,
            scopes=["https://www.googleapis.com/auth/firebase.messaging"],
        )
        credentials.refresh(GoogleAuthRequest())
        return str(credentials.token)

    def send(self, fcm_token: str, payload: dict[str, Any]) -> PushSendResult:
        url = f"https://fcm.googleapis.com/v1/projects/{self.project_id}/messages:send"
        try:
            access_token = self._get_access_token()
        except Exception as error:
            return PushSendResult(accepted=False, retryable=True, error_detail=f"auth_error:{error}")

        body = json.dumps({"message": {"token": fcm_token, **payload}}).encode("utf-8")
        http_request = Request(
            url,
            data=body,
            headers={
                "Authorization": f"Bearer {access_token}",
                "Content-Type": "application/json; charset=utf-8",
            },
            method="POST",
        )
        parsed_url = urlparse(url)
        if parsed_url.scheme != "https" or parsed_url.netloc != "fcm.googleapis.com":
            return PushSendResult(accepted=False, retryable=False, error_detail="invalid_fcm_url")
        try:
            with urlopen(http_request, timeout=10) as response:  # nosec B310
                data = json.loads(response.read().decode("utf-8"))
                return PushSendResult(accepted=True, provider_message_id=data.get("name"))
        except HTTPError as error:
            error_body = error.read().decode("utf-8", errors="replace")
            if error.code in (400, 404) and (
                "UNREGISTERED" in error_body or "INVALID_ARGUMENT" in error_body
            ):
                return PushSendResult(
                    accepted=False,
                    permanent_invalid_token=True,
                    retryable=False,
                    error_detail=f"http_{error.code}:invalid_registration",
                )
            retryable = error.code in (429, 500, 502, 503, 504)
            return PushSendResult(
                accepted=False,
                retryable=retryable,
                error_detail=f"http_{error.code}",
            )
        except Exception as error:
            return PushSendResult(accepted=False, retryable=True, error_detail=type(error).__name__)


class FirebaseClientService:
    def __init__(self, settings: Settings, transport: Any | None = None) -> None:
        self._settings = settings
        self._transport = transport

    @property
    def is_enabled(self) -> bool:
        return self._settings.fcm_enabled

    def public_web_config(self) -> dict[str, str]:
        return self._settings.public_firebase_config()

    def service_worker_context(self) -> dict[str, Any]:
        return {
            "firebase_config_json": json.dumps(self.public_web_config()),
            "fcm_enabled": self.is_enabled,
        }

    def get_transport(self) -> Any | None:
        if self._transport is not None:
            return self._transport
        if not self._settings.fcm_enabled:
            return None
        if not self._settings.firebase_project_id or not self._settings.firebase_credentials_file:
            return None
        self._transport = FCMHttpV1Transport(
            self._settings.firebase_project_id,
            self._settings.firebase_credentials_file,
        )
        return self._transport

    def send_message(self, fcm_token: str, payload: dict[str, Any]) -> PushSendResult:
        transport = self.get_transport()
        if transport is None:
            return PushSendResult(accepted=False, retryable=False, error_detail="fcm_unconfigured")
        result: PushSendResult = transport.send(fcm_token, payload)
        return result
