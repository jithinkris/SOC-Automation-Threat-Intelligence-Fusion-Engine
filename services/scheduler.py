"""Background APScheduler tasks."""
import logging
from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.interval import IntervalTrigger

logger = logging.getLogger(__name__)
_scheduler = None


def start_scheduler(app):
    global _scheduler
    if _scheduler and _scheduler.running:
        return

    _scheduler = BackgroundScheduler(daemon=True)

    interval = app.config.get("INTEL_POLL_INTERVAL_MINUTES", 15)
    corr_window = app.config.get("CORRELATION_WINDOW_MINUTES", 15)
    threshold = app.config.get("CORRELATION_THRESHOLD", 3)

    def run_correlation():
        try:
            from services.correlator import correlate_alerts
            result = correlate_alerts(app, corr_window, threshold)
            logger.info(f"Correlation pass: {result}")
        except Exception as e:
            logger.error(f"Correlation error: {e}")

    _scheduler.add_job(
        func=run_correlation,
        trigger=IntervalTrigger(minutes=corr_window),
        id="correlation_job",
        name="Alert Correlation",
        replace_existing=True,
    )

    _scheduler.start()
    logger.info(f"Scheduler started — correlation every {corr_window}m")
