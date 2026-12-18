import ast
import pathlib
import pytest

# Which Daedalus file imports which. These tests read the import lines (no module is run), so they guard the
# boundaries: between the modules (Proteus -> Huginn -> common, never the other way round; Charon -> common, reading
# Huginn's output only as a file) and between the
# submodules inside a module. A change that adds an import in the wrong direction fails here.

REPO_ROOT = pathlib.Path(__file__).parent.parent
PACKAGES = ["common", "Huginn", "Proteus", "Charon"]     # the Daedalus packages; every .py file in them is a module, e.g. "common.scope"


def modules_in(package):
    return sorted(f"{package}.{path.stem}" for path in (REPO_ROOT / package).glob("*.py") if not path.stem.startswith("__"))


MODULES = [module for package in PACKAGES for module in modules_in(package)]


def daedalus_imports(module):
    # every Daedalus module that module imports, with its package in front ("Proteus.ProteusConfig", "common.scope")
    package, name = module.split(".")
    tree = ast.parse((REPO_ROOT / package / f"{name}.py").read_text())
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module)
            # `from Proteus import ProteusCLI` imports the module Proteus.ProteusCLI
            imported.update(f"{node.module}.{alias.name}" for alias in node.names)
    return {name for name in imported if name in MODULES}


def test_the_shared_code_lives_in_common():
    assert {"common.scope", "common.console", "common.domains"} <= set(MODULES)
    # and is gone from Proteus, so there's one copy of it
    assert not {"Proteus.ProteusScope", "Proteus.ProteusConsole", "Proteus.ProteusHelpers", "Proteus.ProteusConstants"} & set(MODULES)


def test_the_resolver_lives_in_huginn():
    assert {"Huginn.HuginnResolver", "Huginn.HuginnPacer", "Huginn.HuginnResults", "Huginn.HuginnIO", "Huginn.HuginnConfig"} <= set(MODULES)
    assert not {"Proteus.ProteusResolver", "Proteus.ProteusPacer", "Proteus.ProteusResults"} & set(MODULES)


@pytest.mark.parametrize("module", modules_in("Huginn"))
def test_huginn_imports_nothing_from_proteus(module):
    # Huginn works on its own and is used by Proteus, never the other way round
    assert {name for name in daedalus_imports(module) if name.startswith("Proteus.")} == set()


@pytest.mark.parametrize("module", modules_in("Charon"))
def test_charon_imports_only_common(module):
    # Charon reads the resolved.json Huginn and Proteus write, so it never needs their code (decision T2)
    assert {name for name in daedalus_imports(module) if not name.startswith(("Charon.", "common."))} == set()


@pytest.mark.parametrize("module", modules_in("Huginn") + modules_in("Proteus"))
def test_nothing_imports_charon(module):
    # Proteus calling Charon is for later (decision T10); until then nothing depends on it
    assert {name for name in daedalus_imports(module) if name.startswith("Charon.")} == set()


@pytest.mark.parametrize("module", modules_in("common"))
def test_common_imports_nothing_from_the_modules(module):
    # common is shared by every module, so it can't depend on any of them
    assert {name for name in daedalus_imports(module) if not name.startswith("common.")} == set()


@pytest.mark.parametrize("module", ["common.console", "common.scope", "Huginn.HuginnResults", "Charon.CharonResults"])
def test_building_blocks_import_no_other_daedalus_module(module):
    # these know nothing about the pipeline, so anything can use them
    assert daedalus_imports(module) == set()


def test_domain_helpers_stay_about_domain_names():
    assert daedalus_imports("common.domains") <= {"common.scope"}


def test_scope_settings_only_need_the_scope_and_domain_helpers():
    assert daedalus_imports("common.scope_settings") <= {"common.scope", "common.domains"}


def test_the_pacer_only_needs_the_console():
    assert daedalus_imports("Huginn.HuginnPacer") == {"common.console"}


def test_io_depends_on_the_result_shape_not_on_the_resolver():
    assert "Huginn.HuginnResults" in daedalus_imports("Huginn.HuginnIO")
    assert "Huginn.HuginnResolver" not in daedalus_imports("Huginn.HuginnIO")


def test_proteus_io_knows_nothing_about_resolving():
    # writing the results is Huginn's job now
    assert not {name for name in daedalus_imports("Proteus.ProteusIO") if name.startswith("Huginn.")}


def test_there_are_no_circular_imports():
    graph = {module: daedalus_imports(module) for module in MODULES}
    visiting, done = set(), set()

    def visit(module, path):
        if module in done:
            return
        assert module not in visiting, "circular import: " + " -> ".join(path + [module])
        visiting.add(module)
        for imported in graph[module]:
            visit(imported, path + [module])
        visiting.discard(module)
        done.add(module)

    for module in MODULES:
        visit(module, [])
