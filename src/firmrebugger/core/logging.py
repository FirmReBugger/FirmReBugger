import logging
import logging.handlers

import structlog

from firmrebugger.core.config import get_settings

SHARED_PROCESSORS = [
    structlog.contextvars.merge_contextvars,
    structlog.stdlib.add_log_level,
    structlog.stdlib.add_logger_name,
    structlog.processors.TimeStamper(fmt="iso"),
]


def setup_logging(name: str, level: int = logging.INFO) -> None:
    log_dir = get_settings().log_dir
    log_dir.mkdir(parents=True, exist_ok=True)

    console = logging.StreamHandler()
    console.setFormatter(
        structlog.stdlib.ProcessorFormatter(
            processor=structlog.dev.ConsoleRenderer(),
            foreign_pre_chain=SHARED_PROCESSORS,
        )
    )

    file_handler = logging.handlers.RotatingFileHandler(
        log_dir / f"{name}.log", maxBytes=50 * 1024 * 1024, backupCount=5
    )
    file_handler.setFormatter(
        structlog.stdlib.ProcessorFormatter(
            processor=structlog.processors.JSONRenderer(),
            foreign_pre_chain=SHARED_PROCESSORS,
        )
    )

    root = logging.getLogger()
    root.handlers = [console, file_handler]
    root.setLevel(level)
    logging.getLogger("alembic").setLevel(logging.WARNING)

    structlog.configure(
        processors=[
            *SHARED_PROCESSORS,
            structlog.processors.format_exc_info,
            structlog.stdlib.ProcessorFormatter.wrap_for_formatter,
        ],
        logger_factory=structlog.stdlib.LoggerFactory(),
        wrapper_class=structlog.stdlib.BoundLogger,
        cache_logger_on_first_use=True,
    )
