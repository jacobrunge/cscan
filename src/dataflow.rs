use std::collections::HashSet;

use tree_sitter::Node;

use crate::rules::format_arg_index;

enum Mention {
    Declaration,
    Safe,
    Unsafe,
}

fn enclosing_body(node: Node) -> Option<Node> {
    let mut current = node.parent();
    while let Some(n) = current {
        if n.kind() == "function_definition" {
            return n.child_by_field_name("body");
        }
        current = n.parent();
    }
    None
}


