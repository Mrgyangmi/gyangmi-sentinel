from datetime import datetime
from typing import Literal

from pydantic import BaseModel

from app.schemas.events import HistogramBucket


class NetworkOverview(BaseModel):
    range: Literal["1h", "24h", "7d", "30d"]
    start: datetime
    end: datetime
    interval: str
    events: int
    bytes: int
    blocked: int
    dns_queries: int
    dns_failed: int
    ids_alerts: int
    histogram: list[HistogramBucket]
    ids_histogram: list[HistogramBucket]
    by_dataset: dict[str, int]
    protocols: dict[str, int]
    transports: dict[str, int]
    top_talkers_bytes: dict[str, int]
    top_sources: dict[str, int]
    top_destinations: dict[str, int]
    top_ports: dict[str, int]
    top_domains: dict[str, int]
    ids_signatures: dict[str, int]
    ids_by_severity: dict[str, int]
    tls_server_names: dict[str, int]
