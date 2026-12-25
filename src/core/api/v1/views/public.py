from __future__ import annotations

import json
from pathlib import Path

from flask import (
    Response,
    abort,
    current_app,
    jsonify,
    render_template,
    send_file,
    send_from_directory,
    url_for,
)
from flask.views import MethodView

from config.extensions import get_services
from src.core.api.v1.serializers.public import HealthCheckSerializer, WebManifestSerializer
from src.core.api.v1.views.base import GenericView


class HealthCheckView(GenericView):
    serializer_class = HealthCheckSerializer

    def get(self) -> Response:
        return jsonify(self.get_serializer("ok").data)


class WebManifestView(GenericView):
    serializer_class = WebManifestSerializer

    def get(self) -> Response:
        icon_urls = [
            (size, url_for("public.assets", filename=f"mohsinaidev-{size}.png")) for size in (192, 360)
        ]
        manifest = self.get_serializer(icon_urls).data
        return Response(json.dumps(manifest), mimetype="application/manifest+json")


class AssetView(MethodView):
    def get(self, filename: str) -> Response:
        return send_from_directory(current_app.config["ASSETS_FOLDER"], filename)


class FirebaseServiceWorkerView(MethodView):
    def get(self) -> Response:
        firebase_client = get_services().firebase_client
        service_worker_script = render_template(
            "firebase-messaging-sw.js.j2",
            **firebase_client.service_worker_context(),
        )
        response = Response(service_worker_script, mimetype="application/javascript")
        response.headers["Service-Worker-Allowed"] = "/"
        response.headers["Cache-Control"] = "no-store"
        return response


class CertificateSetupView(MethodView):
    def get(self) -> str:
        settings = get_services().settings
        has_public_ca = bool(settings.public_ca_cert_file and Path(settings.public_ca_cert_file).is_file())
        return render_template(
            "certificate_setup.html",
            app_origin=settings.app_origin,
            has_public_ca=has_public_ca,
        )


class CertificateDownloadView(MethodView):
    def get(self) -> Response:
        settings = get_services().settings
        if not settings.public_ca_cert_file:
            abort(404)
        certificate_path = Path(settings.public_ca_cert_file).resolve()
        if not certificate_path.is_file() or certificate_path.suffix.lower() not in {".crt", ".cer", ".pem"}:
            abort(404)
        if "PRIVATE KEY" in certificate_path.read_text(encoding="utf-8", errors="ignore"):
            abort(403)
        return send_file(
            certificate_path,
            mimetype="application/x-x509-ca-cert",
            as_attachment=True,
            download_name="stackwatch-root-ca.crt",
        )
