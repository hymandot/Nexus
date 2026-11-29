from pathlib import Path
import sys

from tree_sitter import Language, Parser
import tree_sitter_rust


def main():
    root = Path(__file__).resolve().parents[1]
    parser = Parser(Language(tree_sitter_rust.language()))
    errors = []
    for path in sorted((root / "crates").rglob("*.rs")):
        tree = parser.parse(path.read_bytes())
        stack = [tree.root_node]
        while stack:
            node = stack.pop()
            if node.type in {"line_comment", "block_comment"}:
                line = node.start_point.row + 1
                errors.append(f"{path.relative_to(root)}:{line}: source comment")
            elif node.type in {"attribute_item", "inner_attribute_item"} and any(
                child.text == b"doc" for attr in node.named_children for child in attr.named_children
            ):
                line = node.start_point.row + 1
                errors.append(f"{path.relative_to(root)}:{line}: documentation attribute")
            else:
                stack.extend(reversed(node.named_children))
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
