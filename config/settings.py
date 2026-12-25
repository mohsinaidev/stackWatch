from __future__ import annotations

import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse, urlsplit
from zoneinfo import ZoneInfo

SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9._:/@-]{1,128}$")
SAFE_ALIAS_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
SAFE_SERVICE_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
SAFE_PATH_RE = re.compile(r"^/[A-Za-z0-9._/-]{1,255}$")
CONTAINER_SSH_IDENTITY = "/home/stackwatch/.ssh/monitor_key"
TIME_HHMM_RE = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")

LOCAL_AGENT_PROVIDERS = frozenset({"auto", "antigravity", "agy", "codex"})
ARCHIVE_AI_PROVIDERS = frozenset({"antigravity", "agy", "codex"})
LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})

NOTIFICATION_CATEGORIES = (
    "availability",
    "recovery",
    "deployments",
    "application_errors",
    "suspicious_activity",
    "resources",
    "monitor_health",
)


def _parse_bool(value: str | None, default: bool = False) -> bool:
    if value is None or value == "":
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _parse_int(value: str | None, default: int, minimum_value: int = 0) -> int:
    if value is None or value.strip() == "":
        return default
    parsed = int(value.strip())
    if parsed < minimum_value:
        raise ValueError(f"Expected integer >= {minimum_value}, got {parsed}")
    return parsed


def _parse_csv(value: str | None) -> list[str]:
    if not value:
        return []
    return [item.strip() for item in value.split(",") if item.strip()]


def _normalize_archive_ai_providers(raw_values: list[str]) -> tuple[str, ...]:
    normalized: list[str] = []
    for raw in raw_values:
        token = raw.strip().lower()
        if not token:
            continue
        if token == "agy":
            token = "antigravity"
        if token not in normalized:
            normalized.append(token)
    return tuple(normalized)


def load_dotenv_file(path: Path) -> dict[str, str]:
    loaded: dict[str, str] = {}
    if not path.is_file():
        return loaded
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
            value = value[1:-1]
        loaded[key] = value
    return loaded


def _normalize_host(raw: str) -> str:
    cleaned = raw.strip()
    if not cleaned:
        return ""
    parsed = urlsplit(cleaned if "://" in cleaned else f"//{cleaned}")
    return (parsed.hostname or "").lower()


def _resolve_trusted_hosts(app_origin: str, configured_hosts: list[str]) -> tuple[str, ...]:
    if any(host == "*" for host in configured_hosts):
        return ("*",)
    hosts: set[str] = set(LOOPBACK_HOSTS)
    origin_host = _normalize_host(app_origin)
    if origin_host:
        hosts.add(origin_host)
    for host in configured_hosts:
        normalized_host = _normalize_host(host)
        if normalized_host:
            hosts.add(normalized_host)
    return tuple(sorted(hosts))


@dataclass(frozen=True)
class EnvironmentTarget:
    name: str
    enabled: bool
    ssh_host_alias: str = ""
    compose_directory: str = ""
    compose_project: str = ""
    compose_files: tuple[str, ...] = ()
    services: tuple[str, ...] = ()
    health_url: str = ""
    audit_source: str = ""
    ssh_identity_file: str = ""
    ssh_known_hosts_file: str = ""
    transport: str = "ssh"
    docker_context: str = "default"
    event_journal_path: str = ""
    event_journal_reader: str = "/usr/local/libexec/stackwatch-event-journal.py"
    ssh_isolated: bool = False
    ssh_hostname: str = ""
    ssh_user: str = ""
    ssh_port: int = 22
    ssh_host_public_key: str = ""


def isolated_ssh_errors(environment: EnvironmentTarget) -> list[str]:
    """Validate explicit connection data without reading any personal SSH files."""
    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives.serialization import load_ssh_public_key

    errors = []
    if not re.fullmatch(r"[A-Za-z0-9:.][A-Za-z0-9._:-]{0,252}", environment.ssh_hostname):
        errors.append("SSH_HOSTNAME must be an explicit hostname or IP address.")
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}", environment.ssh_user):
        errors.append("SSH_USER must be an explicit safe account name.")
    if not 1 <= environment.ssh_port <= 65535:
        errors.append("SSH_PORT must be between 1 and 65535.")
    if not environment.ssh_identity_file:
        errors.append("SSH_IDENTITY_FILE must select a monitoring key.")
    key = environment.ssh_host_public_key
    try:
        if not key or len(key) > 16384 or "\n" in key or "\r" in key:
            raise ValueError("Expected one public host key")
        load_ssh_public_key(key.encode("ascii"))
    except (ValueError, TypeError, UnicodeError, UnsupportedAlgorithm):
        errors.append("SSH_HOST_PUBLIC_KEY must contain one verified OpenSSH public host key.")
    return errors


@dataclass(frozen=True)
class Settings:
    # Single-owner auth (ENV is sole source of truth)
    admin_username: str
    admin_password_hash: str
    session_secret: str
    auth_config_version: str
    session_ttl_seconds: int

    # Serving & HTTPS
    app_origin: str
    bind_host: str
    port: int
    trusted_hosts: tuple[str, ...]
    tls_cert_file: str
    tls_key_file: str
    public_ca_cert_file: str

    # Local state
    state_directory: Path
    sqlite_path: Path
    retention_days: int
    max_state_bytes: int

    # Monitored environments
    environments: dict[str, EnvironmentTarget]

    # Collection & rules
    http_check_interval_seconds: int
    log_check_interval_seconds: int
    ssh_timeout_seconds: int
    max_log_bytes_per_batch: int
    max_concurrent_checks: int
    http_failure_confirm_threshold: int
    rule_5xx_threshold: int
    rule_404_threshold: int
    rule_validation_threshold: int
    rule_auth_fail_threshold: int
    rule_disk_percent_threshold: int
    rule_cooldown_seconds: int
    rule_suppressions: tuple[str, ...]

    # Device subscriptions
    device_subscription_ttl_seconds: int | None
    max_devices: int

    # Firebase Cloud Messaging
    fcm_enabled: bool
    firebase_project_id: str
    firebase_web_api_key: str
    firebase_auth_domain: str
    firebase_app_id: str
    firebase_messaging_sender_id: str
    firebase_vapid_public_key: str
    firebase_credentials_file: str

    # Daily email digest (Gmail / SMTP)
    email_enabled: bool
    smtp_host: str
    smtp_port: int
    smtp_tls_mode: str
    smtp_username: str
    smtp_password: str
    report_from: str
    report_to: str
    report_timezone: str
    report_send_time: str

    # Optional local AI agent (Antigravity / Codex)
    llm_enabled: bool
    llm_provider: str
    llm_model: str
    llm_cli_bin: str
    llm_api_key: str
    llm_max_input_tokens: int
    llm_max_output_tokens: int
    llm_max_tool_steps: int
    llm_max_calls_per_incident: int
    llm_max_calls_per_day: int
    llm_timeout_seconds: int
    rule_memory_percent_threshold: int = 90

    # Tiered retention & permanent archive settings
    archive_enabled: bool = True
    archive_ai_enabled: bool = False
    archive_ai_fallback_order: tuple[str, ...] = ("codex", "antigravity")
    archive_ai_retry_interval_seconds: int = 21600
    archive_ai_max_retries: int = 4
    archive_grace_hours: int = 24
    enrollment_auto_close: bool = False

    def is_trusted_host(self, host_header: str) -> bool:
        if "*" in self.trusted_hosts:
            return True
        return _normalize_host(host_header) in self.trusted_hosts

    def is_trusted_origin(self, origin_header: str) -> bool:
        raw = origin_header.strip()
        if not raw or raw.lower() == "null":
            return False
        parsed = urlsplit(raw)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return False
        expected_scheme = urlsplit(self.app_origin).scheme
        if expected_scheme and parsed.scheme != expected_scheme:
            return False
        return self.is_trusted_host(parsed.netloc)

    def enabled_environment_names(self) -> list[str]:
        return [name for name, environment in self.environments.items() if environment.enabled]

    def public_firebase_config(self) -> dict[str, str]:
        return {
            "projectId": self.firebase_project_id,
            "apiKey": self.firebase_web_api_key,
            "authDomain": self.firebase_auth_domain,
            "appId": self.firebase_app_id,
            "messagingSenderId": self.firebase_messaging_sender_id,
            "vapidPublicKey": self.firebase_vapid_public_key,
        }


@dataclass
class ValidationReport:
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return len(self.errors) == 0


def load_settings(
    environ: Mapping[str, str] | None = None,
    env_file: Path | None = None,
) -> Settings:
    merged: dict[str, str] = {}
    if env_file is not None:
        merged.update(load_dotenv_file(env_file))
    merged.update(os.environ if environ is None else environ)

    def get(key: str, default: str = "") -> str:
        return merged.get(key, default).strip()

    state_directory = Path(get("STATE_DIRECTORY", "./state")).resolve()
    sqlite_raw = get("SQLITE_PATH", "")
    sqlite_path = Path(sqlite_raw).resolve() if sqlite_raw else (state_directory / "stackwatch.sqlite3")
    app_origin = get("APP_ORIGIN", "https://localhost:8443")

    def build_environment(prefix: str, name: str) -> EnvironmentTarget:
        container_ssh = _parse_bool(get("STACKWATCH_CONTAINER_SSH", "false"))
        hostname = get(f"{prefix}_SSH_HOSTNAME")
        return EnvironmentTarget(
            name=name,
            enabled=_parse_bool(get(f"{prefix}_ENABLED", "false")),
            ssh_host_alias=get(f"{prefix}_SSH_HOST_ALIAS"),
            compose_directory=get(f"{prefix}_COMPOSE_DIRECTORY"),
            compose_project=get(f"{prefix}_COMPOSE_PROJECT"),
            compose_files=tuple(_parse_csv(get(f"{prefix}_COMPOSE_FILES"))),
            services=tuple(_parse_csv(get(f"{prefix}_SERVICES"))),
            health_url=get(f"{prefix}_HEALTH_URL"),
            audit_source=get(f"{prefix}_AUDIT_SOURCE"),
            ssh_identity_file=(
                CONTAINER_SSH_IDENTITY
                if container_ssh
                else get(f"{prefix}_SSH_IDENTITY_FILE") or get("STACKWATCH_SSH_KEY_FILE")
            ),
            ssh_known_hosts_file=get(f"{prefix}_SSH_KNOWN_HOSTS_FILE"),
            transport=get(f"{prefix}_TRANSPORT", "local" if name == "local" else "ssh"),
            docker_context=get(f"{prefix}_DOCKER_CONTEXT", "default"),
            event_journal_path=get(f"{prefix}_EVENT_JOURNAL_PATH"),
            event_journal_reader=get(
                f"{prefix}_EVENT_JOURNAL_READER", "/usr/local/libexec/stackwatch-event-journal.py"
            ),
            ssh_isolated=container_ssh or bool(hostname),
            ssh_hostname=hostname,
            ssh_user=get(f"{prefix}_SSH_USER"),
            ssh_port=_parse_int(get(f"{prefix}_SSH_PORT"), 22, minimum_value=1),
            ssh_host_public_key=get(f"{prefix}_SSH_HOST_PUBLIC_KEY"),
        )

    subscription_ttl_raw = get("DEVICE_SUBSCRIPTION_TTL_SECONDS", "")
    subscription_ttl_seconds = (
        _parse_int(subscription_ttl_raw, 0, minimum_value=60) if subscription_ttl_raw else None
    )
    llm_enabled = _parse_bool(get("LLM_ENABLED", "false"))
    archive_ai_enabled_raw = get("ARCHIVE_AI_ENABLED", "")
    archive_ai_enabled = (
        _parse_bool(archive_ai_enabled_raw, default=False) if archive_ai_enabled_raw else llm_enabled
    )
    archive_ai_order_raw = _parse_csv(get("ARCHIVE_AI_FALLBACK_ORDER", "codex,antigravity"))
    archive_ai_fallback_order = (
        _normalize_archive_ai_providers(archive_ai_order_raw)
        if archive_ai_order_raw
        else ("codex", "antigravity")
    )

    return Settings(
        admin_username=get("ADMIN_USERNAME", "owner"),
        admin_password_hash=get("ADMIN_PASSWORD_HASH", ""),
        session_secret=get("SESSION_SECRET", ""),
        auth_config_version=get("AUTH_CONFIG_VERSION", "1"),
        session_ttl_seconds=_parse_int(get("SESSION_TTL_SECONDS"), 43200, minimum_value=300),
        app_origin=app_origin,
        bind_host=get("BIND_HOST", "0.0.0.0"),
        port=_parse_int(get("PORT"), 8443, minimum_value=1),
        trusted_hosts=_resolve_trusted_hosts(app_origin, _parse_csv(get("TRUSTED_HOSTS", ""))),
        tls_cert_file=get("TLS_CERT_FILE", ""),
        tls_key_file=get("TLS_KEY_FILE", ""),
        public_ca_cert_file=get("PUBLIC_CA_CERT_FILE", ""),
        state_directory=state_directory,
        sqlite_path=sqlite_path,
        retention_days=_parse_int(get("RETENTION_DAYS"), 3, minimum_value=1),
        max_state_bytes=_parse_int(get("MAX_STATE_BYTES"), 268435456, minimum_value=1048576),
        environments={
            "local": build_environment("LOCAL", "local"),
            "production": build_environment("PRODUCTION", "production"),
            "staging": build_environment("STAGING", "staging"),
        },
        http_check_interval_seconds=_parse_int(get("HTTP_CHECK_INTERVAL_SECONDS"), 30, minimum_value=10),
        log_check_interval_seconds=_parse_int(get("LOG_CHECK_INTERVAL_SECONDS"), 30, minimum_value=10),
        ssh_timeout_seconds=_parse_int(get("SSH_TIMEOUT_SECONDS"), 15, minimum_value=2),
        max_log_bytes_per_batch=_parse_int(get("MAX_LOG_BYTES_PER_BATCH"), 262144, minimum_value=1024),
        max_concurrent_checks=_parse_int(get("MAX_CONCURRENT_CHECKS"), 4, minimum_value=1),
        http_failure_confirm_threshold=_parse_int(get("HTTP_FAILURE_CONFIRM_THRESHOLD"), 2, minimum_value=1),
        rule_5xx_threshold=_parse_int(get("RULE_5XX_THRESHOLD"), 5, minimum_value=1),
        rule_404_threshold=_parse_int(get("RULE_404_THRESHOLD"), 50, minimum_value=1),
        rule_validation_threshold=_parse_int(get("RULE_VALIDATION_THRESHOLD"), 30, minimum_value=1),
        rule_auth_fail_threshold=_parse_int(get("RULE_AUTH_FAIL_THRESHOLD"), 10, minimum_value=1),
        rule_disk_percent_threshold=_parse_int(get("RULE_DISK_PERCENT_THRESHOLD"), 85, minimum_value=50),
        rule_memory_percent_threshold=_parse_int(get("RULE_MEMORY_PERCENT_THRESHOLD"), 90, minimum_value=50),
        rule_cooldown_seconds=_parse_int(get("RULE_COOLDOWN_SECONDS"), 600, minimum_value=30),
        rule_suppressions=tuple(_parse_csv(get("RULE_SUPPRESSIONS", ""))),
        device_subscription_ttl_seconds=subscription_ttl_seconds,
        max_devices=_parse_int(get("MAX_DEVICES"), 1, minimum_value=1),
        enrollment_auto_close=_parse_bool(get("ENROLLMENT_AUTO_CLOSE", "false")),
        fcm_enabled=_parse_bool(get("FCM_ENABLED", "false")),
        firebase_project_id=get("FIREBASE_PROJECT_ID"),
        firebase_web_api_key=get("FIREBASE_WEB_API_KEY"),
        firebase_auth_domain=get("FIREBASE_AUTH_DOMAIN"),
        firebase_app_id=get("FIREBASE_APP_ID"),
        firebase_messaging_sender_id=get("FIREBASE_MESSAGING_SENDER_ID"),
        firebase_vapid_public_key=get("FIREBASE_VAPID_PUBLIC_KEY"),
        firebase_credentials_file=get("FIREBASE_CREDENTIALS_FILE"),
        email_enabled=_parse_bool(get("EMAIL_ENABLED", "false")),
        smtp_host=get("SMTP_HOST"),
        smtp_port=_parse_int(get("SMTP_PORT"), 587, minimum_value=1),
        smtp_tls_mode=get("SMTP_TLS_MODE", "starttls").lower(),
        smtp_username=get("SMTP_USERNAME"),
        smtp_password=get("SMTP_PASSWORD"),
        report_from=get("REPORT_FROM"),
        report_to=get("REPORT_TO"),
        report_timezone=get("REPORT_TIMEZONE", "Asia/Karachi"),
        report_send_time=get("REPORT_SEND_TIME", "08:00"),
        llm_enabled=llm_enabled,
        llm_provider=get("LLM_PROVIDER", "auto").lower(),
        llm_model=get("LLM_MODEL", ""),
        llm_cli_bin=get("LLM_CLI_BIN", ""),
        llm_api_key=get("LLM_API_KEY", ""),
        llm_max_input_tokens=_parse_int(get("LLM_MAX_INPUT_TOKENS"), 4000, minimum_value=256),
        llm_max_output_tokens=_parse_int(get("LLM_MAX_OUTPUT_TOKENS"), 800, minimum_value=64),
        llm_max_tool_steps=_parse_int(get("LLM_MAX_TOOL_STEPS"), 4, minimum_value=1),
        llm_max_calls_per_incident=_parse_int(get("LLM_MAX_CALLS_PER_INCIDENT"), 1, minimum_value=1),
        llm_max_calls_per_day=_parse_int(get("LLM_MAX_CALLS_PER_DAY"), 20, minimum_value=1),
        llm_timeout_seconds=_parse_int(get("LLM_TIMEOUT_SECONDS"), 45, minimum_value=3),
        archive_enabled=_parse_bool(get("ARCHIVE_ENABLED", "true"), default=True),
        archive_ai_enabled=archive_ai_enabled,
        archive_ai_fallback_order=archive_ai_fallback_order,
        archive_ai_retry_interval_seconds=_parse_int(
            get("ARCHIVE_AI_RETRY_INTERVAL_SECONDS"), 21600, minimum_value=60
        ),
        archive_ai_max_retries=_parse_int(get("ARCHIVE_AI_MAX_RETRIES"), 4, minimum_value=1),
        archive_grace_hours=_parse_int(get("ARCHIVE_GRACE_HOURS"), 24, minimum_value=1),
    )


def validate_settings(settings: Settings, require_tls_files: bool = False) -> ValidationReport:
    from src.ai.investigator import resolve_local_agent_cli

    report = ValidationReport()

    if not settings.admin_username:
        report.errors.append("ADMIN_USERNAME must not be empty.")
    if not settings.admin_password_hash or not settings.admin_password_hash.startswith("scrypt$"):
        report.errors.append(
            "ADMIN_PASSWORD_HASH must be a valid scrypt hash generated via `uv run stackwatch hash-password`."
        )
    if len(settings.session_secret) < 32:
        report.errors.append("SESSION_SECRET must be at least 32 characters.")

    parsed_origin = urlparse(settings.app_origin)
    if parsed_origin.scheme not in {"https", "http"} or not parsed_origin.netloc:
        report.errors.append("APP_ORIGIN must be a valid URL (e.g., https://stackwatch.local:8443).")
    elif parsed_origin.scheme != "https":
        report.errors.append("APP_ORIGIN must use https:// (required for mobile Web Push).")

    if require_tls_files or parsed_origin.scheme == "https":
        if not settings.tls_cert_file or not Path(settings.tls_cert_file).is_file():
            report.errors.append("TLS_CERT_FILE is missing or does not exist.")
        if not settings.tls_key_file or not Path(settings.tls_key_file).is_file():
            report.errors.append("TLS_KEY_FILE is missing or does not exist.")
    if settings.public_ca_cert_file and not Path(settings.public_ca_cert_file).is_file():
        report.warnings.append("PUBLIC_CA_CERT_FILE is set but does not exist on disk.")

    try:
        settings.state_directory.mkdir(parents=True, exist_ok=True)
        probe = settings.state_directory / ".write_probe"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink(missing_ok=True)
    except OSError as error:
        report.errors.append(f"STATE_DIRECTORY is not writable: {error}")

    for environment_name, environment in settings.environments.items():
        if not environment.enabled:
            report.warnings.append(f"Environment '{environment_name}' is disabled.")
            continue
        if environment.transport not in {"ssh", "local"}:
            report.errors.append(f"{environment_name.upper()}_TRANSPORT must be ssh or local.")
        if environment.transport == "local":
            if environment_name != "local":
                report.errors.append("Local command execution is only permitted for the local environment.")
            if not SAFE_ALIAS_RE.fullmatch(
                environment.docker_context
            ) or environment.docker_context.startswith("-"):
                report.errors.append("LOCAL_DOCKER_CONTEXT must be a safe Docker context name.")
            if not environment.compose_directory or not environment.compose_project:
                report.errors.append("Local monitoring requires an explicit Compose directory and project.")
        if not environment.health_url and not environment.ssh_host_alias and environment.transport != "local":
            report.errors.append(
                f"Enabled environment '{environment_name}' must configure HEALTH_URL or SSH_HOST_ALIAS."
            )
        if environment.health_url:
            parsed_health_url = urlparse(environment.health_url)
            if parsed_health_url.scheme not in {"http", "https"} or not parsed_health_url.netloc:
                report.errors.append(f"{environment_name.upper()}_HEALTH_URL is invalid.")
        if environment.ssh_host_alias and not SAFE_ALIAS_RE.match(environment.ssh_host_alias):
            report.errors.append(f"{environment_name.upper()}_SSH_HOST_ALIAS contains unsafe characters.")
        if environment.transport == "ssh" and environment.ssh_host_alias and environment.ssh_isolated:
            report.errors.extend(
                f"{environment_name.upper()}_{error}" for error in isolated_ssh_errors(environment)
            )
            if environment.ssh_identity_file and not Path(environment.ssh_identity_file).is_file():
                report.errors.append(f"{environment_name.upper()}_SSH_IDENTITY_FILE does not exist.")
        if environment.compose_directory and not SAFE_PATH_RE.match(environment.compose_directory):
            report.errors.append(
                f"{environment_name.upper()}_COMPOSE_DIRECTORY must be an absolute safe path."
            )
        if environment.compose_project and not SAFE_ALIAS_RE.match(environment.compose_project):
            report.errors.append(f"{environment_name.upper()}_COMPOSE_PROJECT contains unsafe characters.")
        if environment.event_journal_path:
            if settings.max_log_bytes_per_batch > 1048576:
                report.errors.append("Event journal export requires MAX_LOG_BYTES_PER_BATCH <= 1048576.")
            if environment.transport == "ssh" and not environment.ssh_host_alias:
                report.errors.append(
                    f"{environment_name.upper()}_SSH_HOST_ALIAS is required for event journal reads."
                )
            if not SAFE_PATH_RE.fullmatch(environment.event_journal_path) or not SAFE_PATH_RE.fullmatch(
                environment.event_journal_reader
            ):
                report.errors.append(
                    f"{environment_name.upper()}_EVENT_JOURNAL_PATH and EVENT_JOURNAL_READER must be absolute safe paths."
                )
            if not environment.compose_project:
                report.errors.append(
                    f"{environment_name.upper()}_COMPOSE_PROJECT is required for event journal reads."
                )
        for service in environment.services:
            if not SAFE_SERVICE_RE.match(service):
                report.errors.append(
                    f"{environment_name.upper()}_SERVICES contains unsafe service name: {service}"
                )
        for compose_file in environment.compose_files:
            if not SAFE_TOKEN_RE.match(compose_file) or ".." in compose_file:
                report.errors.append(
                    f"{environment_name.upper()}_COMPOSE_FILES contains unsafe filename: {compose_file}"
                )

    try:
        ZoneInfo(settings.report_timezone)
    except Exception:
        report.errors.append(f"REPORT_TIMEZONE '{settings.report_timezone}' is not a valid IANA timezone.")
    if not TIME_HHMM_RE.match(settings.report_send_time):
        report.errors.append("REPORT_SEND_TIME must be in HH:MM 24-hour format.")

    if settings.fcm_enabled:
        missing = [
            setting_name
            for setting_name, setting_value in {
                "FIREBASE_PROJECT_ID": settings.firebase_project_id,
                "FIREBASE_WEB_API_KEY": settings.firebase_web_api_key,
                "FIREBASE_APP_ID": settings.firebase_app_id,
                "FIREBASE_MESSAGING_SENDER_ID": settings.firebase_messaging_sender_id,
                "FIREBASE_VAPID_PUBLIC_KEY": settings.firebase_vapid_public_key,
                "FIREBASE_CREDENTIALS_FILE": settings.firebase_credentials_file,
            }.items()
            if not setting_value
        ]
        if missing:
            report.errors.append(f"FCM_ENABLED=true but missing required settings: {', '.join(missing)}")
        elif not Path(settings.firebase_credentials_file).is_file():
            report.errors.append("FIREBASE_CREDENTIALS_FILE does not exist on disk.")
    else:
        report.warnings.append("FCM push notifications are disabled (FCM_ENABLED=false).")

    if settings.email_enabled:
        missing = [
            setting_name
            for setting_name, setting_value in {
                "SMTP_HOST": settings.smtp_host,
                "REPORT_FROM": settings.report_from,
                "REPORT_TO": settings.report_to,
            }.items()
            if not setting_value
        ]
        if missing:
            report.errors.append(f"EMAIL_ENABLED=true but missing required settings: {', '.join(missing)}")
        if settings.smtp_tls_mode not in {"starttls", "ssl", "none"}:
            report.errors.append("SMTP_TLS_MODE must be one of: starttls, ssl, none.")
    else:
        report.warnings.append("Daily SMTP email reporting is disabled (EMAIL_ENABLED=false).")

    if settings.llm_enabled:
        provider = settings.llm_provider or "auto"
        if provider in LOCAL_AGENT_PROVIDERS:
            resolved = resolve_local_agent_cli(provider, cli_bin=settings.llm_cli_bin)
            if resolved is None:
                report.errors.append(
                    f"LLM_ENABLED=true with local agent provider '{provider}', but no Antigravity (agy) or Codex CLI binary was found."
                )
        else:
            missing = [
                setting_name
                for setting_name, setting_value in {
                    "LLM_PROVIDER": settings.llm_provider,
                    "LLM_MODEL": settings.llm_model,
                    "LLM_API_KEY": settings.llm_api_key,
                }.items()
                if not setting_value
            ]
            if missing:
                report.errors.append(f"LLM_ENABLED=true but missing required settings: {', '.join(missing)}")
    else:
        report.warnings.append("Optional local AI investigation is disabled (LLM_ENABLED=false).")

    invalid_archive_providers = [
        provider for provider in settings.archive_ai_fallback_order if provider not in ARCHIVE_AI_PROVIDERS
    ]
    if invalid_archive_providers:
        report.errors.append(
            "ARCHIVE_AI_FALLBACK_ORDER contains unsupported provider(s): "
            + ", ".join(invalid_archive_providers)
        )

    return report
