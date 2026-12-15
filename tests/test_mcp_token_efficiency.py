import json
import sys
from pathlib import Path
from typing import Any

import anyio
import pytest
from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

from homeops_ai.build import inspect_vault, rebuild
from homeops_ai.context_compiler import ContextCompilerError, compile_context
from homeops_ai.mcp_server import (
    MCPToolError,
    compile_context_bundle,
    get_build_status,
    run_stable_query,
)
from homeops_ai.query import QueryError, execute_query
from homeops_ai.snapshot import create_snapshot_manifest, write_manifest
from homeops_ai.source_contract import export_snapshot


HEAVY_ID = "22222222-2222-4222-8222-222222222222"
LEGACY_ID = "44444444-4444-4444-8444-444444444444"
BLANK_ID = "66666666-6666-4666-8666-666666666666"

SERVICES_BODY = (
    "The Heavy VM currently runs the HomeOps services stack. " * 3
).strip()
GAPS_BODY = (
    "Heavy VM firewall verification gaps remain unverified live. " * 4
).strip()
BACKUPS_BODY = "Heavy VM backups are rotated weekly by a synthetic job."


def _write_vault(vault: Path) -> None:
    (vault / "Categories").mkdir()
    (vault / "Categories" / "AI.md").write_text(
        '---\nid: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"\n'
        "type: category\nstatus: current\n---\n"
    )
    (vault / "AI Context.md").write_text(
        '---\nid: "11111111-1111-4111-8111-111111111111"\n'
        'categories: ["[[AI]]"]\ntype: context-index\nstatus: current\n'
        "authority: canonical\n---\n"
        "Current priorities link to [[Heavy VM]], [[Blank Stub]], and [[Legacy]].\n"
    )
    (vault / "Heavy VM.md").write_text(
        f'---\nid: "{HEAVY_ID}"\ncategories: ["[[AI]]"]\n'
        "type: current-state\nstatus: current\nauthority: canonical\n---\n"
        f"# Services\n\n{SERVICES_BODY}\n\n"
        f"# Known Verification Gaps\n\n{GAPS_BODY}\n\n"
        f"# Backups\n\n{BACKUPS_BODY}\n"
    )
    (vault / "Legacy.md").write_text(
        f'---\nid: "{LEGACY_ID}"\ncategories: ["[[AI]]"]\n'
        "type: plan\nstatus: historical\nauthority: supporting\n---\n"
        "# Old Plan\n\nLegacy guidance about the retired widget platform.\n"
    )
    (vault / "Blank Stub.md").write_text(
        f'---\nid: "{BLANK_ID}"\ncategories: ["[[AI]]"]\n'
        "type: current-state\nstatus: current\nauthority: canonical\n---\n"
        "## Blank\n\n## Real\n\nActual content here.\n"
    )


def _promote(
    tmp_path: Path, vault: Path, data: Path, *, sequence: int, expected: str | None
) -> tuple[str, str]:
    revision = "a" * 40
    staging = tmp_path / f"snapshot-staging-{sequence}"
    export_snapshot(vault, staging / "vault")
    inspected = inspect_vault(staging / "vault")
    manifest = create_snapshot_manifest(
        staging / "vault",
        inspected,
        created_at=f"2026-08-13T12:0{sequence}:00+00:00",
        package_version="0.4.1",
        source_revision=revision,
    )
    snapshot = tmp_path / "vault-snapshots" / manifest["snapshot_id"]
    snapshot.parent.mkdir(parents=True, exist_ok=True)
    staging.rename(snapshot)
    write_manifest(snapshot / "snapshot.json", manifest)
    build = rebuild(
        snapshot / "vault",
        data,
        snapshot_manifest=manifest,
        snapshot_received_at=f"2026-08-13T12:0{sequence}:30+00:00",
        homeops_version="0.4.1",
        source_revision=revision,
        image_digest="sha256:" + "b" * 64,
        expected_current_deployment_id=expected,
    )
    return build["run_id"], build["deployment_id"]


@pytest.fixture
def data(tmp_path: Path) -> Path:
    """Two versioned builds so previous_deployment is populated."""
    vault = tmp_path / "vault"
    data_dir = tmp_path / "data"
    vault.mkdir()
    _write_vault(vault)
    _, first = _promote(tmp_path, vault, data_dir, sequence=1, expected=None)
    note = vault / "AI Context.md"
    note.write_text(note.read_text(encoding="utf-8") + "\nSecond.\n", encoding="utf-8")
    _promote(tmp_path, vault, data_dir, sequence=2, expected=first)
    return data_dir


def _size(value: Any) -> int:
    return len(json.dumps(value))


def _section(bundle: dict[str, Any], heading: str) -> dict[str, Any]:
    for doc in bundle["documents"]:
        for section in doc["sections"]:
            if section["heading"] == heading:
                return section
    raise AssertionError(f"{heading} not in bundle")


def _key(ordinal: int) -> str:
    return f"{HEAVY_ID}:{ordinal}"


# 1. compact vs verbose ------------------------------------------------------


def test_build_status_compact_preserves_trust_and_is_smaller(data: Path) -> None:
    compact = get_build_status(data)
    verbose = get_build_status(data, verbose=True)

    assert compact["run_id"] == verbose["run_id"]
    assert compact["source_fingerprint"] == verbose["source_fingerprint"]
    assert compact["verified_at"] == verbose["verified_at"]
    assert compact["result"] == "verified"
    assert compact["counts"] == verbose["counts"]
    assert compact["validation"]["valid"] is True
    assert compact["trust_policy"] == verbose["trust_policy"]
    assert "context" in compact["available_queries"]
    assert "sections" in compact["available_queries"]
    assert compact["active"]["current"] == compact["run_id"]
    for field in ("role", "active", "retained", "deployment_id"):
        assert compact["deployment"][field] == verbose["deployment"][field]
    assert compact["deployment"]["role"] == "active"

    assert not (compact["validation"] or {}).get("checks")
    assert _size(compact) < _size(verbose)


def test_query_compact_preserves_provenance_and_is_smaller(data: Path) -> None:
    compact = run_stable_query(data, "link-inventory", max_rows=2)
    verbose = run_stable_query(data, "link-inventory", max_rows=2, verbose=True)

    assert compact["run_id"] == verbose["run_id"]
    assert compact["mcp"]["returned_rows"] == 2
    assert compact["mcp"]["truncated"] is True
    assert "available_queries" not in compact["mcp"]
    assert "available_queries" in verbose["mcp"]
    for field in ("role", "active", "retained", "deployment_id"):
        assert compact["deployment"][field] == verbose["deployment"][field]
    assert _size(compact) < _size(verbose)


def test_context_bundle_compact_preserves_trust_and_is_smaller(data: Path) -> None:
    question = "Change the Heavy VM services"
    compact = compile_context_bundle(data, question, risk_level="risky")
    verbose = compile_context_bundle(data, question, risk_level="risky", verbose=True)

    assert compact["bundle_kind"] == "homeops-context-bundle"
    assert compact["build"]["run_id"] == verbose["build"]["run_id"]
    assert compact["build"]["source_fingerprint"] == (
        verbose["build"]["source_fingerprint"]
    )
    assert compact["trust_policy"] == verbose["trust_policy"]
    assert compact["live_verification"] == verbose["live_verification"]
    assert compact["warnings"] == verbose["warnings"]
    assert compact["selection"]["document_count"] >= 1
    assert (
        compact["selection"]["document_count"]
        == verbose["selection"]["document_count"]
    )

    blob = json.dumps(compact["documents"])
    for forbidden in (
        "selection_reasons",
        "document_rank",
        "document_score",
        "section_score",
        "matched_terms",
    ):
        assert forbidden not in blob
    assert "selection_reasons" in json.dumps(verbose["documents"])
    assert _size(compact) < _size(verbose)


def test_compact_marker_only_on_compact_payloads(data: Path) -> None:
    assert get_build_status(data)["compact"] is True
    assert "compact" not in get_build_status(data, verbose=True)
    question = "Change the Heavy VM services"
    assert compile_context_bundle(data, question)["compact"] is True
    assert "compact" not in compile_context_bundle(data, question, verbose=True)


def test_sections_rejects_unknown_parameters_and_bad_ordinals(data: Path) -> None:
    with pytest.raises(QueryError, match="unknown"):
        execute_query(
            data, "sections", {"title": "Heavy VM", "include_bodies": "false"}
        )
    with pytest.raises(QueryError):
        execute_query(data, "sections", {"title": "Heavy VM", "ordinals": "²"})
    with pytest.raises(QueryError):
        execute_query(data, "sections", {"title": "Heavy VM", "ordinals": "9" * 20})
    with pytest.raises(ContextCompilerError):
        compile_context(
            data,
            "Heavy VM services",
            risk_level="normal",
            known_run_id="x",
            known_sections=[f"{HEAVY_ID}:{'9' * 20}"],
        )


def test_sections_ordinals_excluded_by_heading_filter_raises(data: Path) -> None:
    ordinals = execute_query(data, "sections", {"title": "Heavy VM"})["rows"]
    assert ordinals[0]["heading"] == "Services"
    with pytest.raises(QueryError, match="excluded by heading filter"):
        execute_query(
            data,
            "sections",
            {"title": "Heavy VM", "ordinals": "0,2", "heading": "Backups"},
        )


# 2. blank section stubs -----------------------------------------------------


def test_blank_section_stub_is_skipped_by_context_and_bundle(data: Path) -> None:
    result = execute_query(
        data, "context", {"question": "Blank Stub actual content here"}
    )
    row = next(r for r in result["rows"] if r["document_id"] == BLANK_ID)
    assert [e["heading"] for e in row["evidence"]] == ["Real"]

    bundle = compile_context_bundle(data, "Blank Stub actual content here")
    sections = [
        s
        for doc in bundle["documents"]
        if doc["document_id"] == BLANK_ID
        for s in doc["sections"]
    ]
    assert [s["heading"] for s in sections] == ["Real"]
    assert "Actual content here." in sections[0]["body"]


# 3. sections query ----------------------------------------------------------


@pytest.mark.parametrize(
    "selector",
    [
        {"title": "Heavy VM"},
        {"source_path": "Heavy VM.md"},
        {"document_id": HEAVY_ID},
    ],
)
def test_sections_lookup_by_each_selector(
    data: Path, selector: dict[str, str]
) -> None:
    result = execute_query(data, "sections", selector)
    stable = run_stable_query(data, "sections", selector)

    for payload in (result, stable):
        assert [r["heading"] for r in payload["rows"]] == [
            "Services",
            "Known Verification Gaps",
            "Backups",
        ]
        assert payload["summary"]["document"]["document_id"] == HEAVY_ID
        assert all("body" in r for r in payload["rows"])


def test_sections_requires_exactly_one_selector(data: Path) -> None:
    with pytest.raises(QueryError, match="exactly one"):
        execute_query(data, "sections", {})
    with pytest.raises(QueryError, match="exactly one"):
        execute_query(data, "sections", {"title": "Heavy VM", "source_path": "x"})
    with pytest.raises(MCPToolError, match="exactly one"):
        run_stable_query(data, "sections", {})


def test_sections_heading_and_ordinal_filters(data: Path) -> None:
    single = execute_query(
        data, "sections", {"title": "Heavy VM", "heading": "Backups"}
    )
    assert [r["heading"] for r in single["rows"]] == ["Backups"]
    assert single["rows"][0]["body"].strip() == BACKUPS_BODY

    multi = execute_query(
        data,
        "sections",
        {"title": "Heavy VM", "heading": "Services|Backups"},
    )
    assert [r["heading"] for r in multi["rows"]] == ["Services", "Backups"]

    by_ordinal = execute_query(
        data, "sections", {"title": "Heavy VM", "ordinals": "0"}
    )
    assert [r["ordinal"] for r in by_ordinal["rows"]] == [0]

    with pytest.raises(QueryError, match="available headings") as raised:
        execute_query(
            data, "sections", {"title": "Heavy VM", "heading": "Nonexistent"}
        )
    for heading in ("Services", "Known Verification Gaps", "Backups"):
        assert heading in str(raised.value)
    with pytest.raises(MCPToolError, match="available headings"):
        run_stable_query(
            data, "sections", {"title": "Heavy VM", "heading": "Nonexistent"}
        )


def test_sections_toc_mode_omits_bodies(data: Path) -> None:
    result = execute_query(
        data, "sections", {"title": "Heavy VM", "include_body": "false"}
    )
    assert len(result["rows"]) == 3
    for row in result["rows"]:
        assert {"ordinal", "heading", "char_count"} <= set(row)
        assert "body" not in row
        assert row["char_count"] > 0
    assert result["summary"]["total_chars"] == 0


def test_sections_max_chars_omits_whole_sections_only(data: Path) -> None:
    full = execute_query(data, "sections", {"title": "Heavy VM"})
    bodies = {r["ordinal"]: r["body"] for r in full["rows"]}
    needed = sum(len(b) for b in bodies.values())
    assert needed > 200

    result = execute_query(
        data, "sections", {"title": "Heavy VM", "max_chars": "200"}
    )
    summary = result["summary"]
    assert result["rows"], "at least one small section must fit"
    for row in result["rows"]:
        assert row["body"] == bodies[row["ordinal"]]  # never truncated
    assert sum(len(r["body"]) for r in result["rows"]) <= 200
    assert summary["omitted_by_max_chars"] >= 1
    assert summary["omitted_by_max_chars"] == 3 - len(result["rows"])
    assert summary["needed_chars"] == needed
    assert any("max_chars" in w for w in summary["warnings"])


def test_sections_non_current_document_warns(data: Path) -> None:
    result = execute_query(data, "sections", {"title": "Legacy"})
    assert result["rows"]
    assert any("historical" in w for w in result["summary"]["warnings"])

    current = execute_query(data, "sections", {"title": "Heavy VM"})
    assert current["summary"]["warnings"] == []


# 4. held evidence -----------------------------------------------------------


def _fresh_bundle(data: Path, **kwargs: Any) -> dict[str, Any]:
    return compile_context(
        data, "Heavy VM services verification gaps", risk_level="normal", **kwargs
    )


def test_held_sections_omit_body_and_free_budget(data: Path) -> None:
    first = _fresh_bundle(data)
    run_id = first["build"]["run_id"]
    services = _section(first, "Services")
    gaps = _section(first, "Known Verification Gaps")
    assert "body" in gaps

    # Tight budget: Known Verification Gaps (rank 1) fits, Services does not.
    budget = gaps["char_count"] + 20
    assert budget >= 200
    assert budget < gaps["char_count"] + services["char_count"]
    unheld = _fresh_bundle(data, max_chars=budget)
    assert unheld["selection"]["omitted"].get("character-budget", 0) >= 1
    with pytest.raises(AssertionError):
        _section(unheld, "Services")

    held = _fresh_bundle(
        data,
        max_chars=budget,
        known_run_id=run_id,
        known_sections=[_key(gaps["ordinal"])],
    )
    held_gaps = _section(held, "Known Verification Gaps")
    assert "body" not in held_gaps
    assert held_gaps["held"] is True
    assert held["selection"]["held_section_count"] >= 1
    assert held["selection"]["held_chars_saved"] > 0
    # Freed budget lets Services fit.
    assert "body" in _section(held, "Services")
    assert gaps["ordinal"] != services["ordinal"]

    # Same behaviour through the compact MCP wrapper.
    compact = compile_context_bundle(
        data,
        "Heavy VM services verification gaps",
        max_chars=budget,
        known_run_id=run_id,
        known_sections=[_key(gaps["ordinal"])],
    )
    compact_gaps = _section(compact, "Known Verification Gaps")
    assert compact_gaps == {
        "ordinal": gaps["ordinal"],
        "heading": "Known Verification Gaps",
        "held": True,
    }
    assert compact["selection"]["held_section_count"] >= 1
    assert compact["selection"]["held_chars_saved"] > 0


def test_mismatched_known_run_id_returns_fresh_bodies_and_warns(
    data: Path,
) -> None:
    first = _fresh_bundle(data)
    services = _section(first, "Services")

    bundle = _fresh_bundle(
        data,
        known_run_id="not-the-active-run",
        known_sections=[_key(services["ordinal"])],
    )
    section = _section(bundle, "Services")
    assert section["body"].strip() == SERVICES_BODY
    assert not section.get("held")
    assert bundle["selection"]["held_section_count"] == 0
    assert any("known_run_id" in w for w in bundle["warnings"])


def test_known_sections_validation_fails_closed(data: Path) -> None:
    run_id = _fresh_bundle(data)["build"]["run_id"]
    question = "Heavy VM services"

    with pytest.raises(ContextCompilerError, match="requires known_run_id"):
        compile_context(
            data, question, risk_level="normal", known_sections=[_key(0)]
        )
    with pytest.raises(MCPToolError, match="requires known_run_id"):
        compile_context_bundle(data, question, known_sections=[_key(0)])

    malformed = [
        "not-a-uuid:0",
        f"{HEAVY_ID}:-1",
        HEAVY_ID,
        f"{HEAVY_ID}:abc",
        "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA:0",
    ]
    for item in malformed:
        with pytest.raises(ContextCompilerError):
            compile_context(
                data,
                question,
                risk_level="normal",
                known_run_id=run_id,
                known_sections=[item],
            )
        with pytest.raises(MCPToolError):
            compile_context_bundle(
                data, question, known_run_id=run_id, known_sections=[item]
            )


def test_risky_held_known_verification_gap_is_still_reported(data: Path) -> None:
    question = "Change Heavy VM services verification gaps"
    first = compile_context(data, question, risk_level="risky")
    gaps = _section(first, "Known Verification Gaps")

    held = compile_context(
        data,
        question,
        risk_level="risky",
        known_run_id=first["build"]["run_id"],
        known_sections=[_key(gaps["ordinal"])],
    )
    assert _section(held, "Known Verification Gaps")["held"] is True
    assert held["live_verification"]["known_verification_gaps"] == [
        {"source_path": "Heavy VM.md", "ordinal": gaps["ordinal"], "held": True}
    ]

    compact = compile_context_bundle(
        data,
        question,
        risk_level="risky",
        known_run_id=first["build"]["run_id"],
        known_sections=[_key(gaps["ordinal"])],
    )
    assert compact["live_verification"]["known_verification_gaps"] == [
        {"source_path": "Heavy VM.md", "ordinal": gaps["ordinal"], "held": True}
    ]


# 5. stdio surface -----------------------------------------------------------


def test_stdio_tool_surface_and_end_to_end_calls(data: Path) -> None:
    async def run() -> None:
        server = StdioServerParameters(
            command=str(Path(sys.executable).with_name("homeops-ai")),
            args=["mcp", "--data-dir", str(data)],
        )
        async with stdio_client(server) as (read_stream, write_stream):
            async with ClientSession(read_stream, write_stream) as session:
                await session.initialize()
                tools = await session.list_tools()
                assert {t.name for t in tools.tools} == {
                    "build_status",
                    "context_bundle",
                    "query",
                }
                for tool in tools.tools:
                    assert tool.annotations is not None
                    assert tool.annotations.readOnlyHint is True

                sections = await session.call_tool(
                    "query",
                    {"name": "sections", "params": {"title": "Heavy VM"}},
                )
                assert sections.isError is False
                headings = [
                    r["heading"] for r in sections.structuredContent["rows"]
                ]
                assert headings == [
                    "Services",
                    "Known Verification Gaps",
                    "Backups",
                ]

                bundle = await session.call_tool(
                    "context_bundle",
                    {"question": "Heavy VM services", "risk_level": "normal"},
                )
                assert bundle.isError is False
                assert (
                    bundle.structuredContent["bundle_kind"]
                    == "homeops-context-bundle"
                )
                assert bundle.structuredContent["selection"]["document_count"] >= 1

    anyio.run(run)
