"""AST Parser — Parse source code into abstract syntax trees for analysis."""

import ast
import json
from pathlib import Path
from typing import Optional


class ASTParser:
    """Multi-language AST parser for code analysis."""

    SUPPORTED_LANGUAGES = {"python", "javascript", "typescript", "solidity", "go"}

    def __init__(self):
        self.cache = {}

    def parse_file(self, file_path: str, content: str, language: str) -> Optional[dict]:
        """Parse a file into an AST representation."""
        if language == "py" or language == "python":
            return self._parse_python(content, file_path)
        # For other languages, return a simplified structure
        return self._parse_generic(content, file_path, language)

    def _parse_python(self, content: str, file_path: str) -> Optional[dict]:
        """Parse Python source into AST."""
        try:
            tree = ast.parse(content)
            return {
                "file": file_path,
                "language": "python",
                "imports": self._extract_imports(tree),
                "functions": self._extract_functions(tree),
                "classes": self._extract_classes(tree),
                "globals": self._extract_globals(tree),
                "complexity": self._estimate_complexity(tree),
            }
        except SyntaxError:
            return None

    def _extract_imports(self, tree: ast.AST) -> list[dict]:
        """Extract import statements."""
        imports = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imports.append({"module": alias.name, "alias": alias.asname, "line": node.lineno})
            elif isinstance(node, ast.ImportFrom):
                for alias in node.names:
                    imports.append({
                        "module": f"{node.module}.{alias.name}" if node.module else alias.name,
                        "alias": alias.asname,
                        "line": node.lineno,
                    })
        return imports

    def _extract_functions(self, tree: ast.AST) -> list[dict]:
        """Extract function definitions."""
        functions = []
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                functions.append({
                    "name": node.name,
                    "line": node.lineno,
                    "end_line": node.end_lineno,
                    "args": [arg.arg for arg in node.args.args],
                    "decorators": [ast.dump(d) for d in node.decorator_list],
                    "is_async": isinstance(node, ast.AsyncFunctionDef),
                })
        return functions

    def _extract_classes(self, tree: ast.AST) -> list[dict]:
        """Extract class definitions."""
        classes = []
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef):
                classes.append({
                    "name": node.name,
                    "line": node.lineno,
                    "bases": [ast.dump(b) for b in node.bases],
                    "methods": [
                        n.name for n in node.body
                        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
                    ],
                })
        return classes

    def _extract_globals(self, tree: ast.AST) -> list[dict]:
        """Extract global variable assignments."""
        globals_list = []
        for node in ast.iter_child_nodes(tree):
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        globals_list.append({
                            "name": target.id,
                            "line": node.lineno,
                        })
        return globals_list

    def _estimate_complexity(self, tree: ast.AST) -> int:
        """Estimate cyclomatic complexity."""
        complexity = 1
        for node in ast.walk(tree):
            if isinstance(node, (ast.If, ast.While, ast.For, ast.ExceptHandler,
                                 ast.With, ast.Assert, ast.comprehension)):
                complexity += 1
            elif isinstance(node, ast.BoolOp):
                complexity += len(node.values) - 1
        return complexity

    def _parse_generic(self, content: str, file_path: str, language: str) -> dict:
        """Generic parser for non-Python languages."""
        lines = content.split("\n")
        return {
            "file": file_path,
            "language": language,
            "line_count": len(lines),
            "imports": [],
            "functions": [],
            "classes": [],
            "complexity": len(lines) // 10,  # Rough estimate
        }
