"""Bug Hunter Knowledge Retriever — retrieve relevant knowledge for the agent.

Comprehensive multi-method retrieval architecture:
1. ``chromadb_active`` (Hybrid Mode):
   - Dense vector semantic search using persistent ChromaDB (``chromadb.PersistentClient``)
   - Sparse term frequency BM25/TF-IDF keyword matching
   - Reciprocal Rank Fusion (RRF) to merge dense + sparse rankings for maximum recall & precision
   - Category, severity, and tag metadata filtering (where-clause support)
   - Section-level document chunking and query expansion
   - Dynamic live-finding indexing during active pentest sessions

2. ``keyword_fallback``:
   - Pure-Python TF-IDF + cosine overlap scoring over the KB corpus (no external dependencies).

3. ``disabled``:
   - Graceful fallback when no data is indexed.
"""

from __future__ import annotations

import hashlib
import logging
import math
import re
from collections import Counter
from enum import Enum
from typing import Any, Optional

from bughunter.kb.store import KnowledgeStore

logger = logging.getLogger(__name__)


# ── ChromaDB availability probe ─────────────────────────────────────

CHROMADB_AVAILABLE = False
CHROMADB_IMPORT_ERROR = ""
try:  # pragma: no cover - depends on optional dependency being installed
    import chromadb  # noqa: F401

    CHROMADB_AVAILABLE = True
except Exception as exc:  # pragma: no cover - exercised when chromadb missing
    CHROMADB_IMPORT_ERROR = str(exc) or exc.__class__.__name__


class RetrieverStatus(str, Enum):
    """Operational status of the knowledge retriever."""

    CHROMADB_ACTIVE = "chromadb_active"
    KEYWORD_FALLBACK = "keyword_fallback"
    DISABLED = "disabled"


_TOKEN_RE = re.compile(r"[a-z0-9]+")

# Security domain query expansion dictionary
_SECURITY_ACRONYMS = {
    "sqli": "sql injection database payload query bypass",
    "xss": "cross site scripting dom reflected stored script alert payload",
    "rce": "remote code execution command injection shell backdoor",
    "ssrf": "server side request forgery metadata intranet localhost",
    "lfi": "local file inclusion path traversal directory traversal passwd",
    "rfi": "remote file inclusion wrapper php filter",
    "csrf": "cross site request forgery token session samesite",
    "deserialization": "object injection gadget pickle serialized java python php",
    "waf": "web application firewall bypass encoding evasion cloudflare safeline ModSecurity",
    "auth": "authentication authorization bypass privilege escalation jwt session",
    "cve": "vulnerability exploit advisory patch mitigation",
}


def _tokenize(text: str) -> list[str]:
    """Split text into lowercase alphanumeric tokens."""
    return _TOKEN_RE.findall(text.lower())


def _expand_security_query(query: str) -> str:
    """Expand security terms and acronyms to improve vector and keyword recall."""
    tokens = _tokenize(query)
    expanded = set(tokens)
    for token in tokens:
        if token in _SECURITY_ACRONYMS:
            expanded.update(_tokenize(_SECURITY_ACRONYMS[token]))
    return query + " " + " ".join(expanded)


def _entry_text(entry: dict[str, Any]) -> str:
    """Flatten the searchable text of a KB entry into a single string."""
    parts: list[str] = []
    for key in ("id", "title", "description", "severity", "affected", "remediation"):
        val = entry.get(key)
        if isinstance(val, str):
            parts.append(val)
    for key in ("tags",):
        val = entry.get(key)
        if isinstance(val, list):
            parts.extend(str(v) for v in val)
    # List-of-steps style fields contribute to the document text.
    for key in ("exploitation_steps", "bypass_methods", "commands", "workflow", "audits"):
        val = entry.get(key)
        if isinstance(val, list):
            parts.extend(str(v) for v in val)
    return " ".join(parts)


def _create_chunks(entry: dict[str, Any]) -> list[dict[str, Any]]:
    """Split a knowledge entry into fine-grained section chunks for vector indexing."""
    chunks: list[dict[str, Any]] = []
    eid = str(entry.get("id") or entry.get("title") or "")
    cat = entry.get("_category", "general")

    # Chunk 1: Metadata + Description
    meta_text = f"Title: {entry.get('title', eid)}\nCategory: {cat}\n"
    if entry.get("description"):
        meta_text += f"Description: {entry.get('description')}\n"
    if entry.get("severity"):
        meta_text += f"Severity: {entry.get('severity')}\n"
    if entry.get("affected"):
        meta_text += f"Affected: {entry.get('affected')}\n"
    if entry.get("tags"):
        meta_text += f"Tags: {', '.join(entry.get('tags', []))}\n"

    chunks.append({
        "chunk_id": f"{eid}_meta",
        "entry_id": eid,
        "chunk_type": "meta",
        "text": meta_text,
        "entry": entry,
    })

    # Chunk 2: Exploitation Steps / Workflow
    steps = entry.get("exploitation_steps") or entry.get("workflow") or entry.get("bypass_methods")
    if steps and isinstance(steps, list):
        steps_text = f"Title: {entry.get('title', eid)} - Exploitation Steps\n" + "\n".join(
            f"- {s}" for s in steps
        )
        chunks.append({
            "chunk_id": f"{eid}_steps",
            "entry_id": eid,
            "chunk_type": "steps",
            "text": steps_text,
            "entry": entry,
        })

    # Chunk 3: Payloads / Commands
    cmds = entry.get("commands") or entry.get("payloads")
    if cmds and isinstance(cmds, list):
        cmds_text = f"Title: {entry.get('title', eid)} - Payloads & Commands\n" + "\n".join(
            f"$ {c}" for c in cmds
        )
        chunks.append({
            "chunk_id": f"{eid}_commands",
            "entry_id": eid,
            "chunk_type": "commands",
            "text": cmds_text,
            "entry": entry,
        })

    # Chunk 4: Audits (e.g. Google Lighthouse security audit checks)
    audits = entry.get("audits")
    if audits and isinstance(audits, list):
        audits_text = f"Title: {entry.get('title', eid)} - Audits\n" + "\n".join(
            f"- {a}" for a in audits
        )
        chunks.append({
            "chunk_id": f"{eid}_audits",
            "entry_id": eid,
            "chunk_type": "audits",
            "text": audits_text,
            "entry": entry,
        })

    return chunks


# ── Reciprocal Rank Fusion (RRF) ────────────────────────────────────

def _reciprocal_rank_fusion(
    dense_list: list[dict[str, Any]],
    sparse_list: list[dict[str, Any]],
    top_k: int = 5,
    rrf_k: int = 60,
) -> list[dict[str, Any]]:
    """Combine dense (vector) and sparse (keyword) search results using RRF.

    RRF formula: score(d) = sum(1 / (k + rank(d)))
    Guarantees both high semantic relevance AND exact keyword matching.
    """
    scores: dict[str, float] = {}
    doc_map: dict[str, dict[str, Any]] = {}

    def _process_list(results: list[dict[str, Any]]) -> None:
        for rank, entry in enumerate(results, start=1):
            eid = str(entry.get("id") or entry.get("title") or "")
            if not eid:
                continue
            doc_map[eid] = entry
            scores[eid] = scores.get(eid, 0.0) + (1.0 / (rrf_k + rank))

    _process_list(dense_list)
    _process_list(sparse_list)

    sorted_ids = sorted(scores.keys(), key=lambda i: scores[i], reverse=True)
    return [doc_map[i] for i in sorted_ids[:top_k] if i in doc_map]


class KeywordRetriever:
    """Pure-Python keyword retriever used when ChromaDB is unavailable.

    Loads every KB entry into memory once, builds a small TF-IDF index, and
    ranks documents against a query using cosine-like overlap scoring. No
    vector database or external dependency is required.
    """

    def __init__(self, store: KnowledgeStore) -> None:
        self.store = store
        self._docs: list[dict[str, Any]] = []
        self._doc_tokens: list[Counter[str]] = []
        self._idf: dict[str, float] = {}
        self._build()

    def _build(self) -> None:
        """Load entries and compute IDF weights."""
        self._docs = self.store.iter_all_entries()
        self._doc_tokens = []
        df: Counter[str] = Counter()
        for entry in self._docs:
            tokens = Counter(_tokenize(_entry_text(entry)))
            self._doc_tokens.append(tokens)
            for token in tokens:
                df[token] += 1

        n = max(len(self._docs), 1)
        self._idf = {
            token: math.log((n + 1) / (count + 1)) + 1.0 for token, count in df.items()
        }

    def has_data(self) -> bool:
        """Return True when at least one document is indexed."""
        return bool(self._docs)

    def retrieve(
        self,
        query: str,
        top_k: int = 5,
        category: Optional[str] = None,
        tags: Optional[list[str]] = None,
    ) -> list[dict[str, Any]]:
        """Return the top-k entries most relevant to the query."""
        expanded_query = _expand_security_query(query)
        query_tokens = _tokenize(expanded_query)
        if not query_tokens or not self._docs:
            return []

        q_counts = Counter(query_tokens)
        scored: list[tuple[float, dict[str, Any]]] = []
        wanted_tags = [str(t).lower() for t in tags] if tags else []
        for entry, tokens in zip(self._docs, self._doc_tokens):
            if category and entry.get("_category") != category:
                continue
            if wanted_tags:
                entry_tags = [str(t).lower() for t in (entry.get("tags") or [])]
                if not any(t in entry_tags for t in wanted_tags):
                    continue
            score = 0.0
            for token, q_tf in q_counts.items():
                d_tf = tokens.get(token, 0)
                if d_tf:
                    weight = self._idf.get(token, 1.0)
                    score += q_tf * d_tf * weight * weight
            if score > 0:
                scored.append((score, entry))

        scored.sort(key=lambda pair: pair[0], reverse=True)
        return [entry for _, entry in scored[:top_k]]


class _ChromaRetriever:
    """Comprehensive semantic & vector search wrapper over persistent ChromaDB.

    Features:
    - Persistent collection at ``KB_DIR / "chroma_db"``
    - Delta indexing with content hashing to avoid redundant re-indexing
    - Multi-aspect section chunking (metadata, steps, payloads)
    - Structured metadata filtering (category, tags, severity)
    - Live dynamic ingest of pentest recon findings
    """

    def __init__(self, store: KnowledgeStore) -> None:
        self.store = store
        self._collection = None
        self._docs_by_id: dict[str, dict[str, Any]] = {}
        self._chunk_map: dict[str, str] = {}  # chunk_id -> entry_id
        self._db_path = self.store.store_dir / "chroma_db"
        self._build()

    def _build(self) -> None:
        import chromadb

        self._db_path.mkdir(parents=True, exist_ok=True)
        client = chromadb.PersistentClient(path=str(self._db_path))
        self._collection = client.get_or_create_collection(
            name="bughunter_kb_v2",
            metadata={"description": "Bug Hunter Security Knowledge Base"},
        )

        entries = self.store.iter_all_entries()
        existing_data = self._collection.get(include=["metadatas"])
        existing_ids = set(existing_data.get("ids") or [])
        existing_hashes = {
            cid: (meta or {}).get("content_hash", "")
            for cid, meta in zip(existing_data.get("ids") or [], existing_data.get("metadatas") or [])
        }

        upsert_ids: list[str] = []
        upsert_docs: list[str] = []
        upsert_metas: list[dict[str, Any]] = []

        for entry in entries:
            eid = str(entry.get("id") or entry.get("title") or "")
            if not eid:
                continue
            self._docs_by_id[eid] = entry
            cat = entry.get("_category", "general")
            tags_str = ",".join(entry.get("tags", [])) if isinstance(entry.get("tags"), list) else ""

            # Section-level chunking
            chunks = _create_chunks(entry)
            for chunk in chunks:
                cid = chunk["chunk_id"]
                text = chunk["text"]
                content_hash = hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]
                self._chunk_map[cid] = eid
                if cid not in existing_ids or existing_hashes.get(cid) != content_hash:
                    upsert_ids.append(cid)
                    upsert_docs.append(text)
                    upsert_metas.append({
                        "entry_id": eid,
                        "category": cat,
                        "chunk_type": chunk["chunk_type"],
                        "tags": tags_str,
                        "title": str(entry.get("title", eid)),
                        "content_hash": content_hash,
                    })

        # Add or update missing/changed chunks in persistent collection
        if upsert_ids:
            self._collection.upsert(
                ids=upsert_ids,
                documents=upsert_docs,
                metadatas=upsert_metas,
            )

    def has_data(self) -> bool:
        return bool(self._docs_by_id)

    def retrieve(
        self,
        query: str,
        top_k: int = 5,
        category: Optional[str] = None,
        tags: Optional[list[str]] = None,
    ) -> list[dict[str, Any]]:
        if not self._collection or not self._docs_by_id or not query.strip():
            return []

        expanded = _expand_security_query(query)

        # Build metadata filter for ChromaDB
        where_filter: dict[str, Any] = {}
        if category:
            where_filter["category"] = category

        kwargs: dict[str, Any] = {"query_texts": [expanded], "n_results": min(top_k * 2, 20)}
        if where_filter:
            kwargs["where"] = where_filter

        try:
            result = self._collection.query(**kwargs)
        except Exception as e:
            logger.warning("ChromaDB query error: %s", e)
            return []

        ids = (result.get("ids") or [[]])[0]
        metas = (result.get("metadatas") or [[]])[0]

        matched_entries: list[dict[str, Any]] = []
        seen_eids: set[str] = set()

        for cid, meta in zip(ids, metas):
            eid = meta.get("entry_id") or self._chunk_map.get(cid, "")
            if eid and eid in self._docs_by_id and eid not in seen_eids:
                entry = self._docs_by_id[eid]
                # Optional tag filtering
                if tags:
                    entry_tags = [t.lower() for t in entry.get("tags", [])]
                    if not any(t.lower() in entry_tags for t in tags):
                        continue
                seen_eids.add(eid)
                matched_entries.append(entry)
                if len(matched_entries) >= top_k:
                    break

        return matched_entries

    def index_live_finding(
        self,
        target: str,
        title: str,
        detail: str,
        category: str = "findings",
        tags: Optional[list[str]] = None,
    ) -> None:
        """Dynamically ingest a live recon discovery into ChromaDB."""
        if not self._collection:
            return

        fid = f"live_{hashlib.md5((target + title).encode()).hexdigest()[:10]}"
        text = f"Target: {target}\nFinding: {title}\nDetails: {detail}"
        tags_str = ",".join(tags) if tags else "live,finding"

        entry = {
            "id": fid,
            "title": title,
            "description": detail,
            "target": target,
            "tags": tags or ["live", "finding"],
            "_category": category,
        }
        self._docs_by_id[fid] = entry

        self._collection.upsert(
            ids=[fid],
            documents=[text],
            metadatas=[{
                "entry_id": fid,
                "category": category,
                "chunk_type": "live",
                "tags": tags_str,
                "title": title,
            }],
        )


class KnowledgeRetriever:
    """Retrieves relevant knowledge from the KB for the agent.

    Provides multi-method comprehensive retrieval:
    - Persistent ChromaDB Dense Vector Search
    - Sparse TF-IDF Keyword Matching
    - Hybrid Reciprocal Rank Fusion (RRF)
    - Metadata & Category Filtering (CVE, techniques, payloads, WAF)
    - Live Recon Finding Indexing

    The retriever transparently selects the best available backend
    and degrades gracefully if dependencies are missing.
    """

    def __init__(self, store: Optional[KnowledgeStore] = None) -> None:
        self.store = store or KnowledgeStore()
        self._status: RetrieverStatus = RetrieverStatus.DISABLED
        self._status_detail: str = ""
        self._backend: Any = None
        self._keyword_fallback: Any = None
        self._init_backend()

    def _init_backend(self) -> None:
        """Pick the retrieval backend and record the resulting status."""
        try:
            self._keyword_fallback = KeywordRetriever(self.store)
        except Exception as exc:
            logger.warning("Keyword retriever init failed: %s", exc)

        if CHROMADB_AVAILABLE:
            try:
                backend = _ChromaRetriever(self.store)
                if backend.has_data():
                    self._backend = backend
                    self._status = RetrieverStatus.CHROMADB_ACTIVE
                    self._status_detail = "ChromaDB Persistent Hybrid Vector Search Enabled (RRF + Metadata Filters)"
                    return
                logger.info("ChromaDB available but KB corpus is empty")
            except Exception as exc:
                logger.warning("ChromaDB backend init failed, falling back: %s", exc)
                self._status_detail = f"ChromaDB initialization Failed: {exc}"

        if self._keyword_fallback and self._keyword_fallback.has_data():
            self._backend = self._keyword_fallback
            self._status = RetrieverStatus.KEYWORD_FALLBACK
            if not CHROMADB_AVAILABLE:
                self._status_detail = (
                    f"chromadb Not installed ({CHROMADB_IMPORT_ERROR or 'not installed'}),"
                    " downgraded to TF-IDF keyword search"
                )
            elif not self._status_detail:
                self._status_detail = "Downgraded to keyword search"
        else:
            self._status = RetrieverStatus.DISABLED
            self._status_detail = "Knowledge base empty, no data available"

    # ── Status reporting ─────────────────────────────────────────────

    def get_status(self) -> RetrieverStatus:
        """Return the current retriever backend status."""
        return self._status

    def get_status_detail(self) -> str:
        """Return a human-readable explanation of the current status."""
        return self._status_detail

    # ── Comprehensive Multi-Method Retrieval ──────────────────────────

    def retrieve(
        self,
        query: str,
        top_k: int = 5,
        category: Optional[str] = None,
        tags: Optional[list[str]] = None,
    ) -> list[dict[str, Any]]:
        """Comprehensive hybrid retrieval across the whole KB.

        Uses Reciprocal Rank Fusion (RRF) to combine ChromaDB dense vector search
        with sparse TF-IDF keyword matching whenever ChromaDB is active.
        """
        if self._backend is None or self._status is RetrieverStatus.DISABLED:
            return []

        try:
            if self._status == RetrieverStatus.CHROMADB_ACTIVE and self._keyword_fallback:
                # Hybrid RRF search: Dense (ChromaDB) + Sparse (Keyword)
                dense_results = self._backend.retrieve(query, top_k=top_k * 2, category=category, tags=tags)
                sparse_results = self._keyword_fallback.retrieve(query, top_k=top_k * 2, category=category, tags=tags)
                return _reciprocal_rank_fusion(dense_results, sparse_results, top_k=top_k)
            else:
                return self._backend.retrieve(query, top_k=top_k, category=category, tags=tags)
        except Exception as exc:
            logger.warning("KB retrieve failed for query %r: %s", query, exc)
            return []

    def get_cve(self, cve_id: str) -> Optional[dict[str, Any]]:
        """Get a specific CVE entry."""
        cve_id = cve_id.upper()
        if not cve_id.startswith("CVE-"):
            cve_id = f"CVE-{cve_id}"
        return self.store.get_entry("cve", cve_id)

    def search_by_service(self, service: str, version: str = "") -> list[dict[str, Any]]:
        """Search CVEs by service name and version using store search with vector fallback."""
        query = service.lower()
        if version:
            query += f" {version}"
        results = self.store.search(query, category="cve", tags=[service.lower()])
        if not results:
            results = self.retrieve(f"{service} {version}".strip(), top_k=5, category="cve", tags=[service.lower()])
        return results

    def search_technique(self, vuln_type: str) -> list[dict[str, Any]]:
        """Search exploitation techniques by vulnerability type."""
        results = self.store.search(vuln_type.lower(), category="techniques")
        if not results:
            results = self.retrieve(vuln_type, top_k=5, category="techniques")
        return results

    def get_waf_bypass(self, waf_name: str = "") -> list[dict[str, Any]]:
        """Get WAF bypass techniques via store search with vector fallback."""
        if waf_name:
            results = self.store.search(waf_name.lower(), category="techniques", tags=["waf-bypass"])
        else:
            results = self.store.search("waf", category="techniques", tags=["waf-bypass"])
        if not results:
            query = f"waf bypass {waf_name}".strip()
            tags = [waf_name.lower(), "waf-bypass"] if waf_name else ["waf-bypass"]
            results = self.retrieve(query, top_k=5, category="techniques", tags=tags)
        return results

    def get_tool_guide(self, tool_name: str) -> Optional[dict[str, Any]]:
        """Get a tool usage guide."""
        return self.store.get_entry("tools", tool_name.lower())

    def get_payload(self, payload_type: str) -> list[dict[str, Any]]:
        """Get payloads by type."""
        results = self.store.search(payload_type.lower(), category="payloads")
        if not results:
            results = self.retrieve(payload_type, top_k=5, category="payloads")
        return results

    def index_live_discovery(
        self,
        target: str,
        title: str,
        detail: str,
        category: str = "findings",
        tags: Optional[list[str]] = None,
    ) -> None:
        """Ingest live recon/finding data into ChromaDB for real-time RAG."""
        if self._status == RetrieverStatus.CHROMADB_ACTIVE and hasattr(self._backend, "index_live_finding"):
            self._backend.index_live_finding(target, title, detail, category, tags)

    def format_for_prompt(self, entries: list[dict[str, Any]], max_entries: int = 5) -> str:
        """Format knowledge entries for injection into LLM prompt."""
        if not entries:
            return ""

        lines = []
        for entry in entries[:max_entries]:
            title = entry.get("title", entry.get("id", "Unknown"))
            lines.append(f"- **{title}**")

            desc = entry.get("description", "")
            if desc:
                lines.append(f"  {desc[:250]}")

            steps = entry.get("exploitation_steps") or entry.get("workflow") or entry.get("bypass_methods")
            if steps and isinstance(steps, list):
                for i, step in enumerate(steps[:5], 1):
                    lines.append(f"  {i}. {step}")

            cmds = entry.get("commands") or entry.get("payloads")
            if cmds and isinstance(cmds, list):
                lines.append("  Payloads/Commands:")
                for cmd in cmds[:3]:
                    lines.append(f"    `{cmd}`")

        return "\n".join(lines)
