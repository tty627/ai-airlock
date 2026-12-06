"""AI Airlock v2 Context Compiler: ingestion, Drain log clustering, chunking & CaseStore."""

from __future__ import annotations

from airlock.v2.compiler.case_store import BudgetExceededError, CaseNotFoundError, CaseStore
from airlock.v2.compiler.chunker import chunk_documents, estimate_tokens, rank_chunks
from airlock.v2.compiler.extractors import (
    ARCHIVE_EXTENSIONS,
    RICH_DOCUMENT_EXTENSIONS,
    ArchiveSecurityLimits,
    extract_archive,
    extract_rich_document,
    is_archive_file,
    is_rich_document,
)
from airlock.v2.compiler.ingestion import (
    DEFAULT_IGNORED_DIRS,
    SUPPORTED_EXTENSIONS,
    SUPPORTED_FILENAMES,
    IngestionStrictError,
    ingest_workspace,
    is_supported_text_file,
)
from airlock.v2.compiler.log_cluster import (
    LogCluster,
    LogClusterSummary,
    StackTraceBlock,
    cluster_log_document,
    is_log_like,
)

__all__ = [
    "ARCHIVE_EXTENSIONS",
    "ArchiveSecurityLimits",
    "BudgetExceededError",
    "CaseNotFoundError",
    "CaseStore",
    "DEFAULT_IGNORED_DIRS",
    "IngestionStrictError",
    "LogCluster",
    "LogClusterSummary",
    "RICH_DOCUMENT_EXTENSIONS",
    "SUPPORTED_EXTENSIONS",
    "SUPPORTED_FILENAMES",
    "StackTraceBlock",
    "chunk_documents",
    "cluster_log_document",
    "estimate_tokens",
    "extract_archive",
    "extract_rich_document",
    "ingest_workspace",
    "is_archive_file",
    "is_log_like",
    "is_rich_document",
    "is_supported_text_file",
    "rank_chunks",
]
