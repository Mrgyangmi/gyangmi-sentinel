"""Elasticsearch client and index management for security events."""

from __future__ import annotations

import logging
import threading
from datetime import datetime
from functools import lru_cache

from elasticsearch import Elasticsearch

from app.core.config import get_settings

logger = logging.getLogger("sentinel.search")
_template_lock = threading.Lock()
_template_ready = False

# ECS-aligned mapping. Strings default to keyword; free text fields are explicitly text.
EVENT_MAPPINGS: dict = {
    "dynamic": True,
    "dynamic_templates": [
        {
            "strings_as_keyword": {
                "match_mapping_type": "string",
                "mapping": {"type": "keyword", "ignore_above": 1024},
            }
        },
    ],
    "properties": {
        "@timestamp": {"type": "date"},
        "message": {"type": "text"},
        "tags": {"type": "keyword"},
        "labels": {"type": "object", "dynamic": True},
        "event": {
            "properties": {
                "id": {"type": "keyword"},
                "kind": {"type": "keyword"},
                "category": {"type": "keyword"},
                "type": {"type": "keyword"},
                "action": {"type": "keyword"},
                "outcome": {"type": "keyword"},
                "dataset": {"type": "keyword"},
                "code": {"type": "keyword"},
                "severity": {"type": "integer"},
                "ingested": {"type": "date"},
                "original_timestamp": {"type": "keyword"},
                "dataset_origin": {"type": "keyword"},
            }
        },
        "organization": {"properties": {"id": {"type": "keyword"}}},
        "observer": {
            "properties": {
                "source_id": {"type": "keyword"},
                "source_name": {"type": "keyword"},
                "batch_id": {"type": "keyword"},
            }
        },
        "host": {
            "properties": {
                "name": {"type": "keyword"},
                "ip": {"type": "ip"},
                "os": {"properties": {"family": {"type": "keyword"}}},
            }
        },
        "source": {"properties": {"ip": {"type": "ip"}, "port": {"type": "integer"}}},
        "destination": {"properties": {"ip": {"type": "ip"}, "port": {"type": "integer"}}},
        "network": {
            "properties": {"transport": {"type": "keyword"}, "direction": {"type": "keyword"}}
        },
        "user": {
            "properties": {
                "name": {"type": "keyword"},
                "target": {"properties": {"name": {"type": "keyword"}}},
            }
        },
        "process": {
            "properties": {
                "name": {"type": "keyword"},
                "pid": {"type": "long"},
                "executable": {"type": "keyword"},
                "command_line": {
                    "type": "text",
                    "fields": {"keyword": {"type": "keyword", "ignore_above": 2048}},
                },
            }
        },
        "log": {
            "properties": {
                "level": {"type": "keyword"},
                "original": {"type": "text", "index": False},
                "original_sha256": {"type": "keyword"},
            }
        },
    },
}


@lru_cache
def get_es() -> Elasticsearch:
    settings = get_settings()
    auth = None
    if settings.elasticsearch_username and settings.elasticsearch_password:
        auth = (settings.elasticsearch_username, settings.elasticsearch_password.get_secret_value())
    return Elasticsearch(
        settings.elasticsearch_url,
        basic_auth=auth,
        request_timeout=settings.elasticsearch_timeout_seconds,
        retry_on_timeout=True,
        max_retries=3,
    )


def index_pattern(org_slug: str) -> str:
    """All event indices of one organization (tenant isolation at the index level)."""
    return f"{get_settings().elasticsearch_index_prefix}-{org_slug}-*"


def index_for(org_slug: str, timestamp: datetime) -> str:
    return f"{get_settings().elasticsearch_index_prefix}-{org_slug}-{timestamp:%Y.%m.%d}"


def ensure_index_template(force: bool = False) -> None:
    """Create or update the index template once per process."""
    global _template_ready
    if _template_ready and not force:
        return
    with _template_lock:
        if _template_ready and not force:
            return
        prefix = get_settings().elasticsearch_index_prefix
        get_es().indices.put_index_template(
            name=f"{prefix}-template",
            index_patterns=[f"{prefix}-*"],
            priority=200,
            template={
                "settings": {
                    "number_of_shards": 1,
                    "number_of_replicas": 0,
                    "index.mapping.total_fields.limit": 2000,
                },
                "mappings": EVENT_MAPPINGS,
            },
        )
        _template_ready = True
        logger.info("Elasticsearch index template ready")


def reset_template_cache() -> None:
    global _template_ready
    _template_ready = False
