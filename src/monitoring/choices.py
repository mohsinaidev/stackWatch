from __future__ import annotations

from src.core.choices import TextChoices


class EventSeverity(TextChoices):
    CRITICAL = "critical", "Critical"
    WARNING = "warning", "Warning"
    INFORMATIONAL = "informational", "Informational"


class EventName(TextChoices):
    HTTP_OUTAGE = "http_outage", "HTTP Outage"
    HTTP_RECOVERY = "http_recovery", "HTTP Recovery"
    CONTAINER_OOM = "container_oom", "Container OOM"
    CONTAINER_UNHEALTHY = "container_unhealthy", "Container Unhealthy"
    CONTAINER_CRASH = "container_crash", "Container Crash"
    CONTAINER_RESTART = "container_restart", "Container Restart"
    DEPLOYMENT_DETECTED = "deployment_detected", "Deployment Detected"
    SENSITIVE_PATH_PROBE = "sensitive_path_probe", "Sensitive Path Probe"
    APPLICATION_EXCEPTION = "application_exception", "Application Exception"
    HTTP_5XX_SPIKE = "http_5xx_spike", "HTTP 5xx Spike"
    HTTP_404_SPIKE = "http_404_spike", "HTTP 404 Spike"
    AUTH_FAILURE_SPIKE = "auth_failure_spike", "Auth Failure Spike"
    DISK_HIGH = "disk_high", "Disk High"
    MEMORY_HIGH = "memory_high", "Memory High"
    MONITOR_HEALTH_DEGRADED = "monitor_health_degraded", "Monitor Health Degraded"
