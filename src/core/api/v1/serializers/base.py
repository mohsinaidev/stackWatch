from __future__ import annotations

from collections.abc import Sequence
from typing import Any


class SerializerValidationError(ValueError):
    def __init__(self, errors: dict[str, str] | str) -> None:
        self.errors = {"detail": errors} if isinstance(errors, str) else errors
        message = errors if isinstance(errors, str) else "; ".join(f"{k}: {v}" for k, v in errors.items())
        super().__init__(message)


class BaseSerializer:
    fields: tuple[str, ...] = ()

    def __init__(
        self,
        instance: Any = None,
        *,
        data: Any = None,
        many: bool = False,
        context: dict[str, Any] | None = None,
    ) -> None:
        self.instance = instance
        self.initial_data = data
        self.many = many
        self.context = context or {}
        self._validated_data: dict[str, Any] | None = None
        self._errors: dict[str, str] = {}

    def validate(self, data: dict[str, Any]) -> dict[str, Any]:
        return data

    def is_valid(self, *, raise_exception: bool = False) -> bool:
        self._errors = {}
        raw = self.initial_data if isinstance(self.initial_data, dict) else {}
        try:
            self._validated_data = self.validate(raw)
        except SerializerValidationError as exc:
            self._errors = exc.errors
            self._validated_data = None
            if raise_exception:
                raise
            return False
        return True

    @property
    def validated_data(self) -> dict[str, Any]:
        if self._validated_data is None:
            raise AssertionError("Call .is_valid() before accessing .validated_data.")
        return self._validated_data

    @property
    def errors(self) -> dict[str, str]:
        return self._errors

    def to_representation(self, instance: Any) -> dict[str, Any]:
        if isinstance(instance, dict):
            if self.fields:
                return {field: instance.get(field) for field in self.fields}
            return dict(instance)
        return {field: getattr(instance, field, None) for field in self.fields}

    @property
    def data(self) -> Any:
        if self.many:
            items: Sequence[Any] = self.instance or ()
            return [self.to_representation(item) for item in items]
        return self.to_representation(self.instance)


class ErrorSerializer(BaseSerializer):
    def to_representation(self, instance: Any) -> dict[str, Any]:
        if isinstance(instance, dict):
            payload: dict[str, Any] = {"error": str(instance.get("error", "error"))}
            details = instance.get("details")
            if details:
                payload["details"] = details
            return payload
        return {"error": str(instance)}
