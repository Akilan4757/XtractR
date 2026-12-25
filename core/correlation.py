import logging
import datetime
from typing import List, Dict, Any, Optional
from .database import CaseDatabase
from .timeline import format_utc_iso

logger = logging.getLogger("xtractr.correlation")


class CorrelationEngine:
    def __init__(self, db: CaseDatabase):
        self.db = db

    def correlate_range(
        self,
        start_ms: int,
        end_ms: int,
        artifact_types: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """
        Join artifacts across multiple evidence sources within [start_ms, end_ms].
        Groups matching rows by artifact_type for rapid cross-source pivoting.
        """
        rows = self.db.get_artifacts_in_window(start_ms, end_ms, artifact_types)
        grouped: Dict[str, List[Dict[str, Any]]] = {}
        for row in rows:
            key = row.get("artifact_type") or "UNKNOWN"
            entry = dict(row)
            entry["timestamp_iso"] = format_utc_iso(entry.get("timestamp_utc") or 0)
            grouped.setdefault(key, []).append(entry)

        return {
            "start_ms": int(start_ms),
            "end_ms": int(end_ms),
            "start_iso": format_utc_iso(int(start_ms)),
            "end_iso": format_utc_iso(int(end_ms)),
            "sources_found": sorted(grouped.keys()),
            "total_events": len(rows),
            "events_by_type": grouped,
        }

    def correlate_time_window(
        self,
        center_ms: int,
        window_minutes: int = 15,
        artifact_types: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """Pivot around a specific timestamp +/- `window_minutes` across all sources."""
        delta_ms = max(1, int(window_minutes)) * 60 * 1000
        return self.correlate_range(center_ms - delta_ms, center_ms + delta_ms, artifact_types)

    def _detect_cross_source_bursts(
        self,
        timeline_rows: List[Any],
        bucket_minutes: int = 5,
        min_distinct_types: int = 3,
    ) -> List[Dict[str, Any]]:
        """
        Identify sliding time windows where multiple distinct artifact types
        occurred together (e.g., SMS + Chrome + Call + Location within 5 min),
        avoiding missed bursts across fixed clock-bucket boundaries.
        """
        window_ms = bucket_minutes * 60 * 1000
        bursts: List[Dict[str, Any]] = []
        n = len(timeline_rows)
        right = 0
        last_burst_end = -1

        for left in range(n):
            t_start = timeline_rows[left]["timestamp_utc"]
            if right < left:
                right = left
            while right < n and timeline_rows[right]["timestamp_utc"] - t_start <= window_ms:
                right += 1

            slice_rows = timeline_rows[left:right]
            types = sorted({r["artifact_type"] or "UNKNOWN" for r in slice_rows})
            if len(types) >= min_distinct_types:
                t_end = slice_rows[-1]["timestamp_utc"]
                if t_start > last_burst_end:
                    bursts.append({
                        "window_start_ms": t_start,
                        "window_end_ms": t_end,
                        "window_start_iso": format_utc_iso(t_start),
                        "window_end_iso": format_utc_iso(t_end),
                        "artifact_types": types,
                        "event_count": len(slice_rows),
                    })
                    last_burst_end = t_end
        return bursts

    def run_correlations(self) -> Dict[str, Any]:
        """
        Analyze artifacts for patterns: top actors, activity heatmap,
        suspicious inactivity gaps, grouped counts, and cross-source bursts.
        """
        logger.info("Running Correlation Analysis...")
        results: Dict[str, Any] = {
            "top_actors": [],
            "activity_heatmap": {},
            "suspicious_gaps": [],
            "artifact_counts": {},
            "cross_source_bursts": [],
        }

        cursor = self.db._conn.cursor()

        # 1. Top Actors (Communicators)
        cursor.execute("""
            SELECT actor, COUNT(*) as count
            FROM derived_artifacts
            WHERE artifact_type IN ('SMS', 'CALL_LOG', 'CONTACT', 'SIGNAL', 'WHATSAPP', 'TELEGRAM')
              AND actor != 'DEVICE'
            GROUP BY actor
            ORDER BY count DESC
            LIMIT 10
        """)
        results["top_actors"] = [{"actor": r[0], "count": r[1]} for r in cursor.fetchall()]

        # 2. Grouped artifact counts
        results["artifact_counts"] = self.db.get_artifact_counts()

        # 3. Activity Heatmap (Hour of Day, UTC)
        cursor.execute("SELECT timestamp_utc FROM derived_artifacts WHERE timestamp_utc > 0")
        rows = cursor.fetchall()

        heatmap = {h: 0 for h in range(24)}
        for r in rows:
            ts = r["timestamp_utc"] / 1000.0
            try:
                dt = datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc)
                heatmap[dt.hour] += 1
            except (OSError, OverflowError, ValueError):
                continue

        results["activity_heatmap"] = heatmap

        # 4. Suspicious Gaps (Timeline Inactivity > 6 hours) + Cross-Source Bursts
        cursor.execute("""
            SELECT timestamp_utc, artifact_type
            FROM derived_artifacts
            WHERE timestamp_utc > 0
            ORDER BY timestamp_utc ASC
        """)
        timeline_rows = cursor.fetchall()

        gaps = []
        six_hours_ms = 6 * 60 * 60 * 1000
        for i in range(len(timeline_rows) - 1):
            t1 = timeline_rows[i]["timestamp_utc"]
            t2 = timeline_rows[i + 1]["timestamp_utc"]
            diff = t2 - t1
            if diff > six_hours_ms:
                gaps.append({
                    "start_timestamp": t1,
                    "end_timestamp": t2,
                    "start_utc": format_utc_iso(t1),
                    "end_utc": format_utc_iso(t2),
                    "gap_duration_seconds": int(diff / 1000),
                })
        results["suspicious_gaps"] = gaps
        results["cross_source_bursts"] = self._detect_cross_source_bursts(timeline_rows)

        return results
