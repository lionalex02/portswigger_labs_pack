"""Centralized site audit configuration loader and template generator."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class TargetSettings:
    """Target site connection and execution settings."""

    base_url: str = "https://example.local"
    timeout_sec: float = 10.0
    verify_tls: bool = True
    proxy_url: str = ""
    rate_limit_delay_sec: float = 0.0
    custom_headers: dict[str, str] = field(default_factory=lambda: {"User-Agent": "SiteAuditSkeleton/1.0"})


@dataclass
class IdentitySlot:
    """Account session state and identifier slot for authorized testing."""

    username: str = ""
    password: str = ""
    session_cookie: str = ""
    csrf_token: str = ""
    user_id: str = ""
    role: str = ""


@dataclass
class IdentitiesConfig:
    """Configured identities for authorization and session isolation checks."""

    primary: IdentitySlot = field(default_factory=lambda: IdentitySlot(username="test_user_a", role="user"))
    secondary: IdentitySlot = field(default_factory=lambda: IdentitySlot(username="test_user_b", role="user"))
    admin: IdentitySlot = field(default_factory=lambda: IdentitySlot(username="test_admin", role="admin"))
    session_cookie_name: str = "session"
    tracking_cookie_name: str = "TrackingId"
    csrf_cookie_name: str = "csrfKey"
    csrf_param_name: str = "csrf"


@dataclass
class RoutesConfig:
    """Site route mapping populated once before running checks."""

    home: str = "/"
    catalog_filter: str = "/filter"
    search: str = "/"
    product: str = "/product"
    stock_check: str = "/product/stock"
    login: str = "/login"
    my_account: str = "/my-account"
    account_details: str = "/accountDetails"
    change_email: str = "/my-account/change-email"
    avatar_upload: str = "/my-account/avatar"
    avatar_files_dir: str = "/files/avatars/"
    blog_post: str = "/post"
    post_comment: str = "/post/comment"
    comment_confirm: str = "/post/comment/confirmation"
    feedback: str = "/feedback"
    feedback_submit: str = "/feedback/submit"
    image_fetch: str = "/image"
    next_product: str = "/product/nextProduct"
    user_lookup: str = "/user/lookup"
    forgot_password: str = "/forgot-password"
    chat_download: str = "/download-transcript"
    chat_websocket: str = "/chat"
    admin_panel: str = "/admin"
    role_upgrade: str = "/admin-roles"
    robots_txt: str = "/robots.txt"
    git_dir: str = "/.git/"
    debug_endpoint: str = "/cgi-bin/phpinfo.php"


@dataclass
class ParamsConfig:
    """Query, form, and JSON parameter names across site routes."""

    category: str = "category"
    search: str = "search"
    product_id: str = "productId"
    store_id: str = "storeId"
    stock_api: str = "stockApi"
    filename: str = "filename"
    return_path: str = "returnPath"
    post_id: str = "postId"
    comment: str = "comment"
    website: str = "website"
    email: str = "email"
    username: str = "username"
    password: str = "password"
    user_lookup_key: str = "user"
    user_id: str = "id"
    role_id: str = "roleid"
    redirect_path: str = "path"
    csp_token: str = "token"
    method_override: str = "_method"


@dataclass
class TestIdsConfig:
    """Concrete entity IDs and baseline values used in your test environment."""

    sample_category: str = "Accessories"
    sample_product_id: str = "1"
    sample_store_id: str = "1"
    sample_post_id: str = "1"
    sample_image_name: str = "1.jpg"
    sample_transcript_id: str = "2.txt"
    target_delete_username: str = ""
    target_user_guid: str = ""
    target_reset_token_prefix: str = ""
    expected_safe_cors_origins: list[str] = field(default_factory=list)


@dataclass
class ExternalConfig:
    """Optional external helper URLs for authorized staging/callback testing."""

    callback_host: str = ""
    test_harness_origin: str = ""
    sibling_subdomain_url: str = ""
    trusted_stock_host: str = ""
    internal_admin_url_pattern: str = ""


@dataclass
class ExpectationsConfig:
    """Defensive baselines verified against responses."""

    required_security_headers: list[str] = field(
        default_factory=lambda: ["Content-Security-Policy", "X-Content-Type-Options"]
    )
    require_session_httponly: bool = True
    require_session_samesite: bool = True
    forbid_stacktrace_markers: list[str] = field(
        default_factory=lambda: [
            "Traceback (most recent call last)",
            "Exception in thread",
            "java.lang.",
            "Fatal error:",
            "SyntaxError:",
        ]
    )


@dataclass
class AuditConfig:
    """Top-level centralized configuration parsed from audit_config.json."""

    target: TargetSettings = field(default_factory=TargetSettings)
    identities: IdentitiesConfig = field(default_factory=IdentitiesConfig)
    routes: RoutesConfig = field(default_factory=RoutesConfig)
    params: ParamsConfig = field(default_factory=ParamsConfig)
    test_ids: TestIdsConfig = field(default_factory=TestIdsConfig)
    external: ExternalConfig = field(default_factory=ExternalConfig)
    expectations: ExpectationsConfig = field(default_factory=ExpectationsConfig)
    check_inputs: dict[str, dict[str, str]] = field(default_factory=dict)

    def resolve_dotted(self, dotted_path: str) -> Any:
        """Read a nested configuration value by dotted path (e.g. routes.login)."""
        cur: Any = self
        for part in dotted_path.split("."):
            if isinstance(cur, dict):
                if part not in cur:
                    return None
                cur = cur[part]
            elif hasattr(cur, part):
                cur = getattr(cur, part)
            else:
                return None
        return cur

    def validate_paths(self, paths: tuple[str, ...]) -> tuple[dict[str, Any], tuple[str, ...]]:
        """Resolve required paths and report missing or empty keys."""
        resolved: dict[str, Any] = {}
        missing: list[str] = []
        for p in paths:
            val = self.resolve_dotted(p)
            if val is None or (isinstance(val, str) and not val.strip()):
                missing.append(p)
            else:
                resolved[p] = val
        return resolved, tuple(missing)


def _build_default_check_inputs(labs_ids: list[str]) -> dict[str, dict[str, str]]:
    """Create empty per-check input slots keyed by report lab ID."""
    return {
        lab_id: {
            "route_override": "",
            "param_override": "",
            "test_value": "",
            "expected_marker": "",
            "notes": "",
        }
        for lab_id in labs_ids
    }


def _merge_dataclass(cls: type[Any], raw: dict[str, Any] | None) -> Any:
    """Safely populate a dataclass from partial dictionary input."""
    instance = cls()
    if not isinstance(raw, dict):
        return instance
    for key, val in raw.items():
        if not hasattr(instance, key):
            continue
        cur = getattr(instance, key)
        if hasattr(cur, "__dataclass_fields__") and isinstance(val, dict):
            setattr(instance, key, _merge_dataclass(type(cur), val))
        else:
            setattr(instance, key, val)
    return instance


def build_default_config(lab_ids: list[str] | None = None) -> AuditConfig:
    """Build a fresh default AuditConfig with per-check placeholder slots."""
    cfg = AuditConfig()
    if lab_ids:
        cfg.check_inputs = _build_default_check_inputs(lab_ids)
    return cfg


def save_config(cfg: AuditConfig, path: Path) -> Path:
    """Serialize AuditConfig to indented UTF-8 JSON."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(asdict(cfg), ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return path


def load_config(path: Path | None, target_override: str | None = None, lab_ids: list[str] | None = None) -> AuditConfig:
    """Load AuditConfig from JSON or construct defaults when absent."""
    if path and path.exists():
        raw = json.loads(path.read_text(encoding="utf-8"))
        cfg = AuditConfig(
            target=_merge_dataclass(TargetSettings, raw.get("target")),
            identities=IdentitiesConfig(
                primary=_merge_dataclass(IdentitySlot, (raw.get("identities") or {}).get("primary")),
                secondary=_merge_dataclass(IdentitySlot, (raw.get("identities") or {}).get("secondary")),
                admin=_merge_dataclass(IdentitySlot, (raw.get("identities") or {}).get("admin")),
                session_cookie_name=(raw.get("identities") or {}).get("session_cookie_name", "session"),
                tracking_cookie_name=(raw.get("identities") or {}).get("tracking_cookie_name", "TrackingId"),
                csrf_cookie_name=(raw.get("identities") or {}).get("csrf_cookie_name", "csrfKey"),
                csrf_param_name=(raw.get("identities") or {}).get("csrf_param_name", "csrf"),
            ),
            routes=_merge_dataclass(RoutesConfig, raw.get("routes")),
            params=_merge_dataclass(ParamsConfig, raw.get("params")),
            test_ids=_merge_dataclass(TestIdsConfig, raw.get("test_ids")),
            external=_merge_dataclass(ExternalConfig, raw.get("external")),
            expectations=_merge_dataclass(ExpectationsConfig, raw.get("expectations")),
            check_inputs=raw.get("check_inputs") or {},
        )
    else:
        cfg = build_default_config(lab_ids)

    if target_override:
        cfg.target.base_url = target_override.rstrip("/")
    return cfg
