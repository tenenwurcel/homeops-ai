import re
import uuid
from collections import Counter, defaultdict, deque
from contextlib import ExitStack, contextmanager
from pathlib import Path
from typing import Any, Callable, Iterator

from homeops_ai.database import open_database
from homeops_ai.deployment import (
    DeploymentError,
    deployment_for_run,
    provenance,
    retention_lock,
    run_pin,
    strict_json_loads,
)


FORBIDDEN_GUIDANCE_STATUSES = {"historical", "superseded", "abandoned"}
STOPWORDS = {
    "all",
    "and",
    "are",
    "before",
    "does",
    "for",
    "from",
    "into",
    "its",
    "that",
    "the",
    "this",
    "what",
    "where",
    "which",
    "with",
}
LOW_SIGNAL_HEADINGS = {
    "ai sessions",
    "initial evaluation set",
    "links",
    "prompt",
    "sources",
}
CURRENT_INTENT_TERMS = {"current", "currently", "implemented", "running", "verified"}


class QueryError(RuntimeError):
    pass


def _load_json(path: Path) -> dict[str, Any]:
    parsed = strict_json_loads(path.read_text(encoding="utf-8"))
    if not isinstance(parsed, dict):
        raise QueryError(f"JSON document is not an object: {path}")
    return parsed


def build_manifest(data_dir: Path, run_id: str | None = None) -> dict[str, Any]:
    data = data_dir.resolve()
    try:
        deployment, role, selected = deployment_for_run(data, run_id)
    except DeploymentError as error:
        raise QueryError(str(error)) from error
    path = data / "builds" / selected / "manifest.json"
    if not path.is_file():
        raise QueryError(f"build manifest does not exist: {path}")
    manifest = _load_json(path)
    if manifest.get("result") != "verified":
        raise QueryError(f"build is not verified: {selected}")
    if manifest.get("run_id") != selected:
        raise QueryError("build manifest run ID does not match selected directory")
    safe_database = (data / "builds" / selected / "cozo.db").resolve()
    if not safe_database.is_relative_to((data / "builds").resolve()):
        raise QueryError("selected database path escapes builds directory")
    if deployment is not None:
        for field in (
            "source_fingerprint",
            "artifact_fingerprint",
            "logical_fingerprint",
        ):
            if manifest.get(field) != deployment[field]:
                raise QueryError(f"build/deployment {field} mismatch")
    manifest["_database_path"] = str(safe_database)
    manifest["_deployment_provenance"] = provenance(deployment, role, selected)
    return manifest


@contextmanager
def pinned_build_manifest(
    data_dir: Path, run_id: str | None = None
) -> Iterator[dict[str, Any]]:
    """Resolve and pin one immutable build for the complete read operation."""

    data = data_dir.resolve()
    with ExitStack() as pin_stack:
        try:
            with retention_lock(data, blocking=True, shared=True):
                manifest = build_manifest(data, run_id)
                pin_stack.enter_context(run_pin(data, manifest["run_id"]))
        except DeploymentError as error:
            raise QueryError(str(error)) from error
        # The retention lock protects only selection-to-pin handoff. Holding
        # just the run pin here lets writers build or promote concurrently.
        yield manifest


def _select(client: Any, query: str, columns: list[str]) -> list[dict[str, Any]]:
    rows = client.run(query, immutable=True)["rows"]
    return [
        {
            column: str(value)
            if column.endswith("_id") and value is not None
            else value
            for column, value in zip(columns, row, strict=True)
        }
        for row in rows
    ]


def _documents(client: Any) -> list[dict[str, Any]]:
    return _select(
        client,
        "?[document_id, source_path, title, document_type, status, authority] := "
        "*source_document{document_id, source_path, title}, "
        "*knowledge_document{document_id, document_type, status, authority}",
        ["document_id", "source_path", "title", "document_type", "status", "authority"],
    )


def _sources(client: Any) -> list[dict[str, Any]]:
    return _select(
        client,
        "?[document_id, source_path, source_kind, title] := "
        "*source_document{document_id, source_path, source_kind, title}",
        ["document_id", "source_path", "source_kind", "title"],
    )


def _links(client: Any) -> list[dict[str, Any]]:
    return _select(
        client,
        "?[source_document_id, ordinal, link_kind, raw_target, resolution_state, "
        "resolved_target_id, resolved_target_path] := "
        "*link_occurrence{source_document_id, ordinal, link_kind, raw_target, "
        "resolution_state, resolved_target_id, resolved_target_path}",
        [
            "source_document_id",
            "ordinal",
            "link_kind",
            "raw_target",
            "resolution_state",
            "resolved_target_id",
            "resolved_target_path",
        ],
    )


def _sections(client: Any) -> list[dict[str, Any]]:
    return _select(
        client,
        "?[document_id, ordinal, heading, body] := "
        "*section{document_id, ordinal, heading, body}",
        ["document_id", "ordinal", "heading", "body"],
    )


def _content(client: Any) -> dict[str, str]:
    rows = _select(
        client,
        "?[document_id, raw_markdown] := *document_content{document_id, raw_markdown}",
        ["document_id", "raw_markdown"],
    )
    return {row["document_id"]: row["raw_markdown"] for row in rows}


def _result(
    rows: list[dict[str, Any]], summary: dict[str, Any] | None = None
) -> dict[str, Any]:
    return {"rows": rows, "summary": summary or {"row_count": len(rows)}}


def _canonical_current(client: Any, _: dict[str, str]) -> dict[str, Any]:
    rows = [
        document
        for document in _documents(client)
        if document["authority"] == "canonical" and document["status"] == "current"
    ]
    return _result(sorted(rows, key=lambda row: row["source_path"].casefold()))


def _document_by_id(client: Any, params: dict[str, str]) -> dict[str, Any]:
    document_id = params.get("document_id")
    if not document_id:
        raise QueryError("document-by-id requires parameter: document_id")
    try:
        parsed = uuid.UUID(document_id)
    except (ValueError, AttributeError) as error:
        raise QueryError("document-by-id requires a canonical UUID") from error
    if str(parsed) != document_id:
        raise QueryError("document-by-id requires a canonical UUID")
    rows = [
        document
        for document in _documents(client)
        if document["document_id"] == document_id
    ]
    return _result(rows)


def _links_to(client: Any, params: dict[str, str]) -> dict[str, Any]:
    title = params.get("title")
    if not title:
        raise QueryError("links-to requires parameter: title")
    sources = _sources(client)
    targets = [
        source for source in sources if source["title"].casefold() == title.casefold()
    ]
    if len(targets) != 1:
        raise QueryError(
            f"expected exactly one source titled {title!r}, found {len(targets)}"
        )
    target_id = targets[0]["document_id"]
    documents = {document["document_id"]: document for document in _documents(client)}
    linked = {
        link["source_document_id"]
        for link in _links(client)
        if link["resolution_state"] == "resolved"
        and link["resolved_target_id"] == target_id
    }
    rows = [
        documents[document_id] for document_id in linked if document_id in documents
    ]
    return _result(sorted(rows, key=lambda row: row["source_path"].casefold()))


def _reachable_from(client: Any, params: dict[str, str]) -> dict[str, Any]:
    title = params.get("title")
    if not title:
        raise QueryError("reachable-from requires parameter: title")
    sources = _sources(client)
    roots = [
        source for source in sources if source["title"].casefold() == title.casefold()
    ]
    if len(roots) != 1:
        raise QueryError(
            f"expected exactly one source titled {title!r}, found {len(roots)}"
        )

    edges: dict[str, set[str]] = defaultdict(set)
    for link in _links(client):
        if link["resolution_state"] == "resolved" and link["resolved_target_id"]:
            edges[link["source_document_id"]].add(link["resolved_target_id"])
    reachable = {roots[0]["document_id"]}
    pending = deque(reachable)
    while pending:
        for target in edges[pending.popleft()]:
            if target not in reachable:
                reachable.add(target)
                pending.append(target)

    by_id = {source["document_id"]: source for source in sources}
    rows = [by_id[document_id] for document_id in reachable if document_id in by_id]
    return _result(sorted(rows, key=lambda row: row["source_path"].casefold()))


def _link_inventory(client: Any, _: dict[str, str]) -> dict[str, Any]:
    sources = {source["document_id"]: source for source in _sources(client)}
    rows = []
    for link in _links(client):
        source = sources[link["source_document_id"]]
        rows.append(
            {
                "source_path": source["source_path"],
                "source_title": source["title"],
                **link,
            }
        )
    rows.sort(key=lambda row: (row["source_path"].casefold(), row["ordinal"]))
    by_resolution_state = Counter(row["resolution_state"] for row in rows)
    by_link_kind = Counter(row["link_kind"] for row in rows)
    return _result(
        rows,
        {
            "row_count": len(rows),
            "by_resolution_state": {
                state: by_resolution_state[state]
                for state in ("resolved", "unresolved", "ambiguous", "excluded")
            },
            "by_link_kind": {
                kind: by_link_kind[kind]
                for kind in ("internal", "same-document", "external", "attachment")
            },
        },
    )


def _missing_lifecycle(client: Any, _: dict[str, str]) -> dict[str, Any]:
    rows = [
        document
        for document in _documents(client)
        if any(
            document[field] is None
            for field in ("document_type", "status", "authority")
        )
    ]
    return _result(sorted(rows, key=lambda row: row["source_path"].casefold()))


def _guidance_conflicts(client: Any, _: dict[str, str]) -> dict[str, Any]:
    documents = {document["document_id"]: document for document in _documents(client)}
    canonical_current = {
        document_id
        for document_id, document in documents.items()
        if document["authority"] == "canonical" and document["status"] == "current"
    }
    connections: dict[str, set[str]] = defaultdict(set)
    for link in _links(client):
        source_id = link["source_document_id"]
        target_id = link["resolved_target_id"]
        if link["resolution_state"] != "resolved" or not target_id:
            continue
        if source_id in canonical_current:
            connections[target_id].add(source_id)
        if target_id in canonical_current:
            connections[source_id].add(target_id)

    rows = []
    for document_id, connected_ids in connections.items():
        document = documents.get(document_id)
        if not document or document["status"] not in FORBIDDEN_GUIDANCE_STATUSES:
            continue
        rows.append(
            {
                **document,
                "connected_current_paths": sorted(
                    documents[item]["source_path"] for item in connected_ids
                ),
            }
        )
    return _result(sorted(rows, key=lambda row: row["source_path"].casefold()))


def _terms(question: str) -> list[str]:
    words = re.findall(r"[a-z0-9]+(?:[_.-][a-z0-9]+)*", question.casefold())
    return sorted(
        {
            word
            for word in words
            if (len(word) >= 3 or word == "not") and word not in STOPWORDS
        }
    )


def _excerpt(body: str, terms: list[str], limit: int = 360) -> str:
    compact = " ".join(body.split())
    positions = [compact.casefold().find(term) for term in terms]
    positions = [position for position in positions if position >= 0]
    start = max(0, (min(positions) if positions else 0) - 80)
    excerpt = compact[start : start + limit]
    if start:
        excerpt = "..." + excerpt
    if start + limit < len(compact):
        excerpt += "..."
    return excerpt


def _context(client: Any, params: dict[str, str]) -> dict[str, Any]:
    question = params.get("question")
    if not question:
        raise QueryError("context requires parameter: question")
    try:
        limit = int(params.get("limit", "5"))
    except ValueError as error:
        raise QueryError("context limit must be an integer") from error
    if limit < 1 or limit > 25:
        raise QueryError("context limit must be between 1 and 25")

    terms = _terms(question)
    if not terms:
        raise QueryError("context question contains no searchable terms")
    current_intent = bool(CURRENT_INTENT_TERMS.intersection(terms))
    contents = _content(client)
    sections: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for section in _sections(client):
        sections[section["document_id"]].append(section)

    ranked = []
    for document in _documents(client):
        if document["status"] in FORBIDDEN_GUIDANCE_STATUSES:
            continue
        title = document["title"].casefold()
        raw = contents.get(document["document_id"], "").casefold()
        matched = [term for term in terms if term in title or term in raw]
        if not matched:
            continue
        title_score = sum(18 for term in terms if term in title)
        evidence = []
        for section in sections.get(document["document_id"], []):
            if not (section["body"] or "").strip():
                continue
            heading = (section["heading"] or "").casefold()
            if heading in LOW_SIGNAL_HEADINGS:
                continue
            text = f"{heading} {section['body']}".casefold()
            section_matches = [term for term in terms if term in text]
            if section_matches:
                section_score = (
                    len(section_matches) * 4
                    + sum(8 for term in terms if term in heading)
                    + min(sum(text.count(term) for term in section_matches), 6)
                )
                evidence.append(
                    {
                        "ordinal": section["ordinal"],
                        "heading": section["heading"],
                        "matched_terms": section_matches,
                        "excerpt": _excerpt(section["body"], section_matches),
                        "score": section_score,
                    }
                )
        evidence.sort(key=lambda item: (-item["score"], item["ordinal"]))
        authority_score = (
            10
            if document["authority"] == "canonical"
            else 2
            if document["authority"] == "supporting"
            else 0
        )
        status_score = {
            "current": 8,
            "in-progress": 4,
            "planned": 2,
            "done": -4,
        }.get(document["status"], 0)
        current_intent_score = 0
        if current_intent:
            if document["document_type"] == "current-state":
                current_intent_score += 24
            if document["document_type"] in {"plan", "runbook"}:
                current_intent_score -= 12
            if document["status"] == "done":
                current_intent_score -= 8
        section_score = evidence[0]["score"] if evidence else 0
        score = (
            title_score
            + section_score
            + authority_score
            + status_score
            + current_intent_score
        )
        ranked.append(
            {
                **document,
                "score": score,
                "score_components": {
                    "title": title_score,
                    "best_section": section_score,
                    "authority": authority_score,
                    "status": status_score,
                    "current_intent": current_intent_score,
                },
                "matched_terms": matched,
                "evidence": evidence[:3],
            }
        )

    ranked.sort(key=lambda row: (-row["score"], row["source_path"].casefold()))
    return _result(
        ranked[:limit],
        {
            "row_count": min(len(ranked), limit),
            "search_terms": terms,
            "candidate_count": len(ranked),
        },
    )


def _bool_param(params: dict[str, str], name: str, default: str) -> str:
    value = params.get(name, default)
    if value not in {"true", "false"}:
        raise QueryError(f"sections {name} must be 'true' or 'false'")
    return value


def _sections_document(client: Any, params: dict[str, str]) -> dict[str, Any]:
    selectors = [
        name for name in ("title", "source_path", "document_id") if name in params
    ]
    if len(selectors) != 1 or any(not params[name].strip() for name in selectors):
        raise QueryError(
            "sections requires exactly one of: title, source_path, document_id"
        )
    name = selectors[0]
    value = params[name]
    documents = _documents(client)
    if name == "document_id":
        try:
            parsed = uuid.UUID(value)
        except (ValueError, AttributeError) as error:
            raise QueryError("sections requires a canonical UUID") from error
        if str(parsed) != value:
            raise QueryError("sections requires a canonical UUID")
        matches = [item for item in documents if item["document_id"] == value]
    else:
        matches = [
            item
            for item in documents
            if (item[name] or "").casefold() == value.casefold()
        ]
    if len(matches) != 1:
        raise QueryError(
            f"expected exactly one document with {name} {value!r}, found {len(matches)}"
        )
    return matches[0]


def _sections_query(client: Any, params: dict[str, str]) -> dict[str, Any]:
    allowed_keys = {
        "title",
        "source_path",
        "document_id",
        "heading",
        "ordinals",
        "include_body",
        "include_empty",
        "max_chars",
    }
    unknown = sorted(set(params) - allowed_keys)
    if unknown:
        raise QueryError(f"sections received unknown parameters: {unknown}")
    doc = _sections_document(client, params)
    include_body =_bool_param(params, "include_body", "true") == "true"
    include_empty = _bool_param(params, "include_empty", "false") == "true"

    max_chars: int | None = None
    if "max_chars" in params:
        try:
            max_chars = int(params["max_chars"])
        except ValueError as error:
            raise QueryError("sections max_chars must be an integer") from error
        if max_chars < 200:
            raise QueryError("sections max_chars must be at least 200")

    requested_ordinals: set[int] | None = None
    if "ordinals" in params:
        segments = [segment.strip() for segment in params["ordinals"].split(",")]
        if not segments or not all(
            segment.isascii() and segment.isdigit() and len(segment) <= 9
            for segment in segments
        ):
            raise QueryError(
                "sections ordinals must be comma-separated non-negative integers"
            )
        requested_ordinals = {int(segment) for segment in segments}

    requested_headings: list[str] | None = None
    if "heading" in params:
        requested_headings = [segment.strip() for segment in params["heading"].split("|")]
        if not requested_headings or not all(requested_headings):
            raise QueryError("sections heading requires non-empty names separated by |")

    all_sections = sorted(
        (
            section
            for section in _sections(client)
            if section["document_id"] == doc["document_id"]
        ),
        key=lambda section: section["ordinal"],
    )
    if requested_ordinals is not None:
        available = {section["ordinal"] for section in all_sections}
        if not requested_ordinals <= available:
            raise QueryError(
                "sections ordinals not found; available ordinals: "
                + ", ".join(str(ordinal) for ordinal in sorted(available))
            )
        candidates = [s for s in all_sections if s["ordinal"] in requested_ordinals]
    elif not include_empty:
        candidates = [s for s in all_sections if (s["body"] or "").strip()]
    else:
        candidates = all_sections

    matched = candidates
    if requested_headings is not None:
        present = {(s["heading"] or "").strip().casefold() for s in candidates}
        missing = [h for h in requested_headings if h.casefold() not in present]
        if missing:
            available_headings = sorted(
                {
                    s["heading"].strip()
                    for s in all_sections
                    if (s["heading"] or "").strip() and (s["body"] or "").strip()
                }
            )
            raise QueryError(
                f"sections heading not found: {missing!r}; available headings: "
                f"{available_headings!r}"
            )
        wanted = {h.casefold() for h in requested_headings}
        matched = [
            s for s in candidates if (s["heading"] or "").strip().casefold() in wanted
        ]
        if requested_ordinals is not None:
            excluded = sorted(requested_ordinals - {s["ordinal"] for s in matched})
            if excluded:
                raise QueryError(
                    f"sections ordinals excluded by heading filter: {excluded}"
                )

    matched_sections = len(matched)
    needed_chars = sum(len(s["body"] or "") for s in matched)
    selected = matched
    omitted_by_max_chars = 0
    if include_body and max_chars is not None:
        selected = []
        total = 0
        for section in matched:
            size = len(section["body"] or "")
            if total + size <= max_chars:
                selected.append(section)
                total += size
        omitted_by_max_chars = matched_sections - len(selected)

    rows = []
    for section in selected:
        body = section["body"] or ""
        row = {
            "ordinal": section["ordinal"],
            "heading": section["heading"],
            "char_count": len(body),
        }
        if include_body:
            row["body"] = body
        rows.append(row)

    warnings: list[str] = []
    if doc["status"] in FORBIDDEN_GUIDANCE_STATUSES:
        warnings.append(
            f"Requested document has non-current lifecycle status {doc['status']!r}; "
            "do not treat as current guidance."
        )
    summary: dict[str, Any] = {
        "row_count": len(rows),
        "matched_sections": matched_sections,
        "document": {
            key: doc[key]
            for key in (
                "document_id",
                "source_path",
                "title",
                "document_type",
                "status",
                "authority",
            )
        },
        "total_chars": sum(row["char_count"] for row in rows) if include_body else 0,
    }
    if omitted_by_max_chars > 0:
        summary["omitted_by_max_chars"] = omitted_by_max_chars
        summary["needed_chars"] = needed_chars
        warnings.append(
            "Some matched sections were omitted by max_chars; raise max_chars to "
            "needed_chars to avoid partial evidence."
        )
    summary["warnings"] = warnings
    return _result(rows, summary)


QUERY_HANDLERS: dict[str, Callable[[Any, dict[str, str]], dict[str, Any]]] = {
    "canonical-current": _canonical_current,
    "context": _context,
    "document-by-id": _document_by_id,
    "guidance-conflicts": _guidance_conflicts,
    "link-inventory": _link_inventory,
    "links-to": _links_to,
    "missing-lifecycle": _missing_lifecycle,
    "reachable-from": _reachable_from,
    "sections": _sections_query,
}


def query_names() -> list[str]:
    return sorted(QUERY_HANDLERS)


def execute_query(
    data_dir: Path,
    name: str,
    params: dict[str, str] | None = None,
    *,
    run_id: str | None = None,
) -> dict[str, Any]:
    with pinned_build_manifest(data_dir, run_id) as manifest:
        return execute_query_for_manifest(manifest, name, params)


def execute_query_for_manifest(
    manifest: dict[str, Any],
    name: str,
    params: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Execute against a manifest held by :func:`pinned_build_manifest`."""

    if name not in QUERY_HANDLERS:
        raise QueryError(
            f"unknown query {name!r}; choose from: {', '.join(query_names())}"
        )
    with open_database(Path(manifest["_database_path"])) as client:
        result = QUERY_HANDLERS[name](client, params or {})
    return {
        "schema_version": 1,
        "run_id": manifest["run_id"],
        "deployment": manifest["_deployment_provenance"],
        "query": name,
        "parameters": params or {},
        **result,
    }
