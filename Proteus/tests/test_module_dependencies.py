import ast
import pathlib
import pytest

# Which Proteus submodule imports which. These tests read the import lines (no module is run), so they guard the
# boundaries between submodules: a change that adds an import in the wrong direction fails here.

PROTEUS_DIR = pathlib.Path(__file__).parent.parent
MODULES = sorted(path.stem for path in PROTEUS_DIR.glob("Proteus*.py"))


def proteus_imports(module):
    tree = ast.parse((PROTEUS_DIR / f"{module}.py").read_text())
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module)
    return {name for name in imported if name in MODULES}


def test_the_new_submodules_exist():
    assert {"ProteusConsole", "ProteusPacer", "ProteusResults", "ProteusScope"} <= set(MODULES)


@pytest.mark.parametrize("module", ["ProteusConstants", "ProteusConsole", "ProteusResults", "ProteusScope"])
def test_building_blocks_import_no_other_proteus_module(module):
    # these know nothing about the pipeline, so anything (and later other Daedalus modules) can use them
    assert proteus_imports(module) == set()


def test_the_pacer_only_needs_the_console():
    assert proteus_imports("ProteusPacer") == {"ProteusConsole"}


def test_io_depends_on_the_result_shape_not_on_the_resolver():
    assert "ProteusResults" in proteus_imports("ProteusIO")
    assert "ProteusResolver" not in proteus_imports("ProteusIO")


def test_helpers_stay_about_domain_names():
    assert proteus_imports("ProteusHelpers") <= {"ProteusConstants", "ProteusScope"}


def test_there_are_no_circular_imports():
    graph = {module: proteus_imports(module) for module in MODULES}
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
