from __future__ import annotations

import json
from typing import Any

from sentinelx_api.core.config import Settings
from sentinelx_api.core.logging import get_logger

log = get_logger("sentinelx.kafka")


class KafkaBridge:
    """Optional Redpanda/Kafka publisher that degrades gracefully when Kafka is disabled."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    async def publish(self, topic: str, key: str, payload: dict[str, Any]) -> bool:
        if not self.settings.kafka_enabled:
            return False
        try:
            from aiokafka import AIOKafkaProducer

            producer = AIOKafkaProducer(bootstrap_servers=self.settings.kafka_bootstrap_servers)
            await producer.start()
            try:
                await producer.send_and_wait(
                    topic,
                    key=key.encode("utf-8"),
                    value=json.dumps(payload, default=str).encode("utf-8"),
                )
            finally:
                await producer.stop()
            return True
        except Exception as exc:
            log.warning(f"Kafka publish skipped ({topic}): {exc}")
            return False
