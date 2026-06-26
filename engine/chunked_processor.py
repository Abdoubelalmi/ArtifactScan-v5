"""
engine/chunked_processor.py — DEPRECATED
This module is superseded by engine/stream_processor.py which provides
a correct two-pass approach with consistent global IsolationForest scoring.

Kept for backwards compatibility only. All new code should use:
  from engine.stream_processor import process_large_dataset, LiveEventQueue
"""

# Re-export everything from stream_processor for backwards compatibility
from engine.stream_processor import (
    ProcessingStats,
    chunk_dataframe,
    build_cross_source_index,
    ChunkedPostMortemProcessor,
    LiveEventQueue,
    process_large_dataset,
)

__all__ = [
    "ProcessingStats",
    "chunk_dataframe",
    "build_cross_source_index",
    "ChunkedPostMortemProcessor",
    "LiveEventQueue",
    "process_large_dataset",
]
