"""Development build: emit one readable, standard-library-only analysis file."""
from __future__ import annotations

import ast
from pathlib import Path
import textwrap

COMPONENTS = (
    'analysis_contracts', 'kernel_io', 'process_identity', 'process_network',
    'memory_context', 'process_files', 'process_activity', 'process_pending',
    'process_execution', 'process_output', 'analysis_pipeline', 'process_relations',
)


def dependency_graph(directory):
    """Check closed, ordered dependencies before creating the standalone build."""
    directory = Path(directory)
    positions = {name: i for i, name in enumerate(COMPONENTS)}
    graph = {}
    for name in COMPONENTS:
        tree = ast.parse((directory / (name + '.py')).read_text(encoding='utf-8-sig'))
        imports = set()
        # Direct module launchers import the CLI only when run as a script.
        # They are omitted from the standalone file and are not reader dependencies.
        body = [node for node in tree.body if not (
            isinstance(node, ast.If) and ast.unparse(node.test) == "__name__ == '__main__'")]
        for node in ast.walk(ast.Module(body=body, type_ignores=[])):
            if isinstance(node, ast.Import):
                imports.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imports.add(node.module)
        local = {module for module in imports if (directory / (module + '.py')).is_file()}
        missing = local - positions.keys()
        if missing:
            raise ValueError(f'{name} imports undeclared components: {sorted(missing)}')
        late = [module for module in local if positions[module] >= positions[name]]
        if late:
            raise ValueError(f'{name} has cyclic/out-of-order dependencies: {sorted(late)}')
        graph[name] = sorted(local)
    return graph


def component_source(name, source):
    tree = ast.parse(source)
    lines = source.splitlines(keepends=True)
    starts = [0]
    for line in lines:
        starts.append(starts[-1] + len(line))
    edits = []
    discarded = []
    for node in tree.body:
        if isinstance(node, ast.If) and ast.unparse(node.test) == "__name__ == '__main__'":
            discarded.append(node)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == 'main' and name == 'process_identity':
            discarded.append(node)
    for node in ast.walk(tree):
        if hasattr(node, 'lineno') and any(parent.lineno <= node.lineno <= parent.end_lineno for parent in discarded):
            continue
        replacement = None
        if isinstance(node, ast.ImportFrom) and node.module == '__future__':
            replacement = ''
        elif isinstance(node, ast.ImportFrom) and node.module in COMPONENTS:
            if any(alias.name == '*' for alias in node.names):
                raise ValueError('Wildcard component import is not supported')
            replacement = '; '.join(f'{alias.asname or alias.name} = _components[{node.module!r}].{alias.name}' for alias in node.names)
        elif isinstance(node, ast.Import) and any(alias.name in COMPONENTS for alias in node.names):
            if not all(alias.name in COMPONENTS for alias in node.names):
                raise ValueError('Split mixed component/standard-library import first')
            replacement = '; '.join(f'{alias.asname or alias.name} = _components[{alias.name!r}]' for alias in node.names)
        if replacement is not None:
            edits.append((starts[node.lineno-1]+node.col_offset, starts[node.end_lineno-1]+node.end_col_offset, replacement))
    for node in discarded:
        edits.append((starts[node.lineno-1], starts[node.end_lineno], ''))
    for start, end, replacement in sorted(edits, reverse=True):
        source = source[:start] + replacement + source[end:]
    return source.rstrip()


def build(directory=None, output=None):
    directory = Path(directory) if directory else Path(__file__).resolve().parent
    dependency_graph(directory)
    output = Path(output) if output else directory.parents[1] / 'scripts' / 'process_relations.py'
    parts = ['''"""Process-centred Linux KernelDump relationships in one standalone script.

Usage: python process_relations.py -s SYMBOLS -f MEMORY -m MANIFEST -o relations.json
Only Python's standard library is required. No adjacent Python files are needed.
Built from the development components under tools/lib/process_relations.
"""
from __future__ import annotations
from types import SimpleNamespace as _Component

_components = {}
''']
    for name in COMPONENTS:
        source = component_source(name, (directory / (name + '.py')).read_text(encoding='utf-8-sig'))
        parts.append(f'\n# ---- {name} ----\ndef _load_{name}():\n' + textwrap.indent(source, '    ') +
                     f'\n    return _Component(**locals())\n\n_components[{name!r}] = _load_{name}()\n')
    parts.append('''
# Public reader API and the single command-line entry point.
analyze_dump = _components['process_relations'].analyze_dump
load_manifests = _components['process_relations'].load_manifests
build_data = _components['process_output'].build_data
resolve_pointer = _components['process_output'].resolve_pointer
resolve_file = _components['process_output'].resolve_file
resolve_contents = _components['process_output'].resolve_contents
content_spans = _components['process_output'].content_spans
socket_streams = _components['process_output'].socket_streams
resolve_call = _components['process_output'].resolve_call
resolve_fd = _components['process_output'].resolve_fd
resolve_resource = _components['process_output'].resolve_resource
resolve_thread = _components['process_output'].resolve_thread
resolve_fields = _components['process_output'].resolve_fields
resolve_resource_links = _components['process_output'].resolve_resource_links
find_memory_regions = _components['process_output'].find_memory_regions
render_tree = _components['process_output'].render_tree
main = _components['process_relations'].main

if __name__ == '__main__':
    raise SystemExit(main())
''')
    result = '\n'.join(parts)
    compile(result, str(output), 'exec')
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(result, encoding='utf-8', newline='\n')
    return output


if __name__ == '__main__':
    print(build())
