"""Topic package auto-discovery and registration."""

from __future__ import annotations

from site_checker.models import TopicSpec
from site_checker.topics._base import TOPIC_REGISTRY

# Import all topic modules in PortSwigger Web Security Academy order.
from site_checker.topics import (  # noqa: F401
    access_control,
    additional_topics,
    cors,
    csrf,
    file_upload,
    information_disclosure,
    nosql_injection,
    os_command_injection,
    path_traversal,
    sql_injection,
    ssrf,
    xss,
)


def get_registered_topics(include_additional: bool = True) -> list[TopicSpec]:
    """Return all registered topics sorted by PortSwigger site order."""
    topics = [
        t for t in TOPIC_REGISTRY.values()
        if include_additional or t.report_block is not None
    ]
    return sorted(topics, key=lambda t: (t.site_number, t.slug))
