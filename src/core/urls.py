from __future__ import annotations

from dataclasses import dataclass

from flask.views import View

from src.core.api.v1.views.home import HomeView
from src.core.api.v1.views.public import (
    AssetView,
    CertificateDownloadView,
    CertificateSetupView,
    FirebaseServiceWorkerView,
    HealthCheckView,
    WebManifestView,
)


@dataclass(frozen=True)
class URLRule:
    rule: str
    view_class: type[View]
    name: str
    methods: tuple[str, ...]


public_urlpatterns: tuple[URLRule, ...] = (
    URLRule("/assets/<path:filename>", AssetView, "assets", ("GET",)),
    URLRule("/healthz", HealthCheckView, "healthz", ("GET",)),
    URLRule("/manifest.webmanifest", WebManifestView, "webmanifest", ("GET",)),
    URLRule("/firebase-messaging-sw.js", FirebaseServiceWorkerView, "firebase_sw", ("GET",)),
    URLRule("/setup/certificate", CertificateSetupView, "setup_certificate", ("GET",)),
    URLRule("/setup/certificate/ca.crt", CertificateDownloadView, "download_public_ca", ("GET",)),
)

home_urlpatterns: tuple[URLRule, ...] = (URLRule("/", HomeView, "index", ("GET",)),)

urlpatterns: tuple[URLRule, ...] = (*public_urlpatterns, *home_urlpatterns)
