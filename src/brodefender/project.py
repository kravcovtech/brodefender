"""Which project folder to audit.

Order: explicit ``project_path`` argument → IDE workspace environment variables → ask the user
(MCP elicitation form or ``need_input``).

The server's own working directory is never used implicitly: launchers such as ``uv --directory``
may start the server outside the user's project, and auditing the wrong directory would be unsafe.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Literal

from mcp.server.elicitation import AcceptedElicitation, CancelledElicitation, DeclinedElicitation
from mcp.server.mcpserver import Context, Elicit
from pydantic import BaseModel, Field, create_model

from brodefender.i18n import Lang, is_en, tr, use_lang
from brodefender.interaction import NeedInput, form_fields, supports_form

PROJECT_ENV_VARS: tuple[str, ...] = (
    "BRODEFENDER_PROJECT_DIR",
    "CLAUDE_PROJECT_DIR",
    "CODEX_PROJECT_DIR",
    "ANTIGRAVITY_WORKSPACE_DIR",
    "WORKSPACE_FOLDER",
)


class ProjectDir(BaseModel):
    path: str
    source: Literal[
        "argument",
        "BRODEFENDER_PROJECT_DIR",
        "CLAUDE_PROJECT_DIR",
        "CODEX_PROJECT_DIR",
        "ANTIGRAVITY_WORKSPACE_DIR",
        "WORKSPACE_FOLDER",
        "form",
    ]


class ProjectForm(BaseModel):
    path: str = Field(description="Полный путь к папке проекта на этом компьютере")


def project_form_schema() -> type[ProjectForm]:
    if not is_en():
        return ProjectForm
    return create_model(
        "ProjectForm",
        __base__=ProjectForm,
        path=(str, Field(description="Full path to the project folder on this computer")),
    )


ProjectAnswer = AcceptedElicitation[ProjectForm] | DeclinedElicitation | CancelledElicitation | ProjectDir | NeedInput


def usable_dir(raw: str | None) -> Path | None:
    if not raw:
        return None
    p = Path(raw).expanduser()
    return p.resolve() if p.is_dir() else None


def find_project(project_path: str | None) -> ProjectDir | None:
    if project_path is not None:
        p = usable_dir(project_path)
        return ProjectDir(path=str(p), source="argument") if p else None
    for env_name in PROJECT_ENV_VARS:
        p = usable_dir(os.environ.get(env_name))
        if p is not None:
            return ProjectDir(path=str(p), source=env_name)  # type: ignore[arg-type]
    return None


async def resolve_project(
    project_path: str | None, ctx: Context, lang: Lang | None = None
) -> ProjectDir | NeedInput | Elicit[ProjectForm]:
    with use_lang(lang):
        found = find_project(project_path)
        if found:
            return found
        msg = (
            tr(
                f"Папка «{project_path}» не найдена. Укажите путь к проекту.",
                f'Folder "{project_path}" not found. Specify the project path.',
            )
            if project_path
            else tr(
                "Не удалось определить папку проекта. Укажите путь к проекту.",
                "Could not determine the project folder. Specify the project path.",
            )
        )
        schema = project_form_schema()
        if supports_form(ctx):
            return Elicit(msg, schema)
        return NeedInput(
            fields=form_fields(schema),
            message=msg + tr(" Передайте его в аргументе project_path.", " Pass it in the project_path argument."),
        )
