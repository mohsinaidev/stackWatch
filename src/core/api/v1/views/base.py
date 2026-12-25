from __future__ import annotations

from typing import Any

from flask import Response, jsonify
from flask.views import MethodView

from config.security import AuthenticatedAPIView
from src.core.api.v1.serializers.base import BaseSerializer, ErrorSerializer


class SerializerMixin:
    serializer_class: type[BaseSerializer] | None = None

    def get_serializer_class(self) -> type[BaseSerializer]:
        if self.serializer_class is None:
            raise NotImplementedError(f"{type(self).__name__} must define 'serializer_class'.")
        return self.serializer_class

    def get_serializer(
        self,
        instance: Any = None,
        *,
        data: Any = None,
        many: bool = False,
        context: dict[str, Any] | None = None,
    ) -> BaseSerializer:
        serializer_cls = self.get_serializer_class()
        return serializer_cls(instance=instance, data=data, many=many, context=context)

    def serialized_response(
        self,
        instance: Any,
        *,
        many: bool = False,
        envelope: str | None = None,
        status_code: int = 200,
        serializer_class: type[BaseSerializer] | None = None,
        context: dict[str, Any] | None = None,
    ) -> tuple[Response, int]:
        serializer = (
            serializer_class(instance=instance, many=many, context=context)
            if serializer_class is not None
            else self.get_serializer(instance, many=many, context=context)
        )
        payload: Any = {envelope: serializer.data} if envelope else serializer.data
        return jsonify(payload), status_code

    @staticmethod
    def error_response(
        error: str,
        status_code: int = 400,
        *,
        details: dict[str, str] | None = None,
    ) -> tuple[Response, int]:
        raw: Any = {"error": error, "details": details} if details else error
        return jsonify(ErrorSerializer(raw).data), status_code


class GenericView(SerializerMixin, MethodView):
    pass


class GenericAPIView(SerializerMixin, AuthenticatedAPIView):
    pass
