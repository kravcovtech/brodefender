"""Stage 2.2: stack detection on local fixtures."""

from __future__ import annotations

from pathlib import Path

import pytest

from brodefender.stack import LocalSource, detect


def make(root: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return root


def names(root: Path) -> set[tuple[str, str]]:
    return {(s.name, s.root) for s in detect(LocalSource(root))}


@pytest.mark.parametrize(
    ("files", "expected"),
    [
        ({"wp-includes/version.php": "<?php $wp_version = '6.9.4';", "wp-config.php": "<?php"}, {("wordpress", "")}),
        ({"bitrix/.settings.php": "<?php return [];"}, {("bitrix", "")}),
        ({"composer.json": '{"require": {"laravel/framework": "^11.0"}}', "artisan": ""}, {("laravel", "")}),
        ({"composer.json": '{"require": {"symfony/framework-bundle": "7.1.*"}}'}, {("symfony", "")}),
        ({"composer.json": '{"require": {"yiisoft/yii2": "~2.0"}}'}, {("yii", "")}),
        ({"manage.py": "", "requirements.txt": "Django==5.2\n"}, {("django", "")}),
        ({"pyproject.toml": '[project]\ndependencies = ["fastapi>=0.110", "uvicorn"]\n'}, {("fastapi", "")}),
        ({"package.json": '{"dependencies": {"next": "15.5.7", "react": "19.1.2"}}'}, {("nextjs", "")}),
        ({"package.json": '{"dependencies": {"express": "^5"}}'}, {("node", "")}),
        ({"index.php": "<?php"}, {("php", "")}),
    ],
)
def test_single_stack(tmp_path: Path, files: dict[str, str], expected: set) -> None:
    assert names(make(tmp_path, files)) == expected


def test_versions_read_from_markers(tmp_path: Path) -> None:
    make(tmp_path, {"wp-includes/version.php": "<?php\n$wp_version = '6.9.4';\n"})
    (wp,) = detect(LocalSource(tmp_path))
    assert wp.version == "6.9.4"


def test_bitrix_version_read_beyond_depth(tmp_path: Path) -> None:
    make(
        tmp_path,
        {
            "www/bitrix/.settings.php": "<?php return [];",
            "www/bitrix/modules/main/classes/general/version.php": '<?php define("SM_VERSION","25.100.0");',
        },
    )
    (bx,) = detect(LocalSource(tmp_path))
    assert (bx.name, bx.root, bx.version) == ("bitrix", "www", "25.100.0")


def test_mixed_project(tmp_path: Path) -> None:
    make(
        tmp_path,
        {
            "public_html/wp-includes/version.php": "<?php $wp_version = '7.0.1';",
            "public_html/package.json": '{"devDependencies": {"vite": "5"}}',  # theme tooling, not a Node app
            "bot/requirements.txt": "aiogram==3.4\n",
            "front/package.json": '{"dependencies": {"next": "16.4.1"}}',
        },
    )
    assert names(tmp_path) == {("wordpress", "public_html"), ("python", "bot"), ("nextjs", "front")}


def test_vendor_and_node_modules_ignored(tmp_path: Path) -> None:
    make(
        tmp_path,
        {
            "composer.json": '{"require": {"laravel/framework": "^11"}}',
            "vendor/symfony/framework-bundle/composer.json": '{"require": {"symfony/framework-bundle": "7"}}',
            "node_modules/next/package.json": '{"dependencies": {"next": "15"}}',
        },
    )
    assert names(tmp_path) == {("laravel", "")}


def test_empty_project(tmp_path: Path) -> None:
    assert detect(LocalSource(tmp_path)) == []
