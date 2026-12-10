"""the README and `.mcp.json.example` are safe to copy from and agree with the server."""

from __future__ import annotations

import re
from collections.abc import Callable
from contextlib import AbstractAsyncContextManager
from pathlib import Path

from conftest import Rig
from ndxer_mcp import server as srv

OpenRig = Callable[..., AbstractAsyncContextManager[Rig]]
ROOT = Path(__file__).resolve().parent.parent
README = (ROOT / "README.md").read_text()
EXAMPLE = (ROOT / ".mcp.json.example").read_text()
TWELVE = [
    "account_usage",
    "dns_records",
    "list_subdomains",
    "related_domains",
    "expand_signal",
    "same_name_domains",
    "reverse_ip",
    "who_uses_host",
    "search_txt",
    "list_investigations",
    "get_investigation",
    "next_page",
]


def code_blocks() -> list[str]:
    return re.findall(r"```[a-z]*\n(.*?)```", README, flags=re.S)


def documented() -> list[str]:
    """The text a reader copies: every fenced block of the README and the example file."""
    return [*code_blocks(), EXAMPLE]


def test_there_are_commands_to_check() -> None:
    assert len(code_blocks()) >= 6
    assert any("claude mcp add" in b for b in code_blocks())


def test_quick_start_and_the_other_headings_exist() -> None:
    headings = re.findall(r"^#{2,3} (.+)$", README, flags=re.M)
    for wanted in (
        "Quick start",
        "1. Get an ndxer API key",
        "2. Install",
        "3. Give the server the key",
        "4. First question",
        "What you get",
        "Reporting what you find",
        "Recipes",
        "Settings",
        "Units, plans and rate limits",
        "Troubleshooting",
        "Development",
        "About",
    ):
        assert wanted in headings, wanted
    assert 'href="#quick-start"' in README


async def test_every_registered_tool_and_prompt_is_in_the_readme(open_rig: OpenRig) -> None:
    async with open_rig() as rig:
        tools = [t.name for t in (await rig.mcp.list_tools()).tools]
        prompts = [p.name for p in (await rig.mcp.list_prompts()).prompts]
    assert sorted(tools) == sorted(TWELVE)
    for name in [*tools, *prompts]:
        assert f"`{name}`" in README, name


def test_the_install_commands_match_the_real_entry_point() -> None:
    assert "uvx --from git+https://github.com/southax/ndxer-mcp ndxer-mcp" in README
    pyproject = (ROOT / "pyproject.toml").read_text()
    assert 'ndxer-mcp = "ndxer_mcp.__main__:main"' in pyproject
    assert "--check" in README
    assert "uvx" in EXAMPLE
    assert "not published" not in README.lower()


def test_no_key_in_any_documented_command() -> None:
    for block in documented():
        # The only key-shaped text allowed is the literal placeholder `ndx_live_...`.
        assert not re.search(r"ndx_[A-Za-z0-9_-]{4,}", block.replace("ndx_live_...", "")), block
        for line in block.splitlines():
            if "NDXER_API_KEY=" in line:
                assert line.strip() == "NDXER_API_KEY=<your key>", line


def test_no_api_url_no_env_file_flag_no_personal_home_path() -> None:
    for block in documented():
        assert "NDXER_API_URL" not in block
        assert "--env-file" not in block
        assert not re.search(
            r"/home/[A-Za-z0-9_.-]+|/Users/[A-Za-z0-9_.-]+|[A-Za-z]:\\Users", block
        )
    assert "git+https://github.com/southax/ndxer-mcp" in EXAMPLE


def test_the_key_is_not_written_with_echo_or_overwritten() -> None:
    steps = README.split("### 3. Give the server the key")[1].split("### 4. First question")[0]
    assert "echo" not in steps
    assert "> ~/.ndxer.env" not in steps
    assert "with an editor" in steps
    assert "chmod 600 ~/.ndxer.env" in steps


def _units(text: str) -> set[int]:
    return {int(n) for n in re.findall(r"\d+", text)} | (
        {0} if re.search(r"(?i)free", text) else set()
    )


def test_the_tool_table_lists_the_twelve_tools_with_the_costs_of_the_descriptions() -> None:
    table = README.split("| Tool | Answers | Units |")[1].split("\n\n")[0]
    rows = re.findall(r"^\| `(\w+)` \| .*? \| (.*?) \|$", table, flags=re.M)
    assert [name for name, _ in rows] == TWELVE
    assert set(srv.DESCRIPTIONS) == set(TWELVE)
    for name, cell in rows:
        description = srv.DESCRIPTIONS[name]
        costs = {
            int(n)
            for a, b in re.findall(r"\b(\d+)(?: to (\d+))? units?\b", description)
            for n in (a, b)
            if n
        }
        if re.search(r"(?i)\bfree\b", description):
            costs.add(0)
        assert _units(cell) == costs, (name, cell, description)


def test_the_dns_records_example_is_the_golden_file() -> None:
    golden = (ROOT / "tests" / "golden" / "dns_records.txt").read_text().rstrip("\n")
    assert any(b.rstrip("\n") == golden for b in code_blocks())


def test_reporting_section_has_the_rules_of_the_prompts() -> None:
    section = README.split("### Reporting what you find")[1].split("### Units and paging")[0]
    for phrase in (
        "last observed",
        '"not observed by ndxer", not "missing"',
        "evidence, not proof of ownership",
        "not that the service is in use",
        "List what was not checked",
        "leads to verify, not conclusions",
    ):
        assert phrase in section, phrase
    for text in srv.PROMPTS.values():
        assert text.endswith(srv.REPORTING)
