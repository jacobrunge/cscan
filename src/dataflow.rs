use std::collections::HashSet;

use tree_sitter::Node;

use crate::rules::format_arg_index;

enum Mention {
    Declaration,
    Safe,
    Unsafe,
}

/// This will be a function already shown to only read the argument at 'index'. if it
/// takes '...' and never calls 'va_arg', its variadic args are only forwarded to v*printf as well
#[derive(Clone, Copy)]
struct ReadOnlyCall<'a> {
    name: &'a str,
    index: usize,
    variadic_from: Option<usize>,
}

/// Returns true if the variable `var` can only hold string-literal content
/// within its enclosing function.
pub fn holds_only_literals(var: Node, source: &str) -> bool {
    check_variable(var, source, None, 1)
}

fn check_variable(var: Node, source: &str, read_only: Option<ReadOnlyCall>, depth: u32) -> bool {
    let Some(body) = enclosing_body(var) else {
        return false;
    };
    let name = text(var, source);

    // The variable plus every buffer it points to (`data = dataBuffer;`).
    let mut tracked = HashSet::from([name]);
    visit(body, &mut |node| {
        if node.kind() == "assignment_expression" {
            let left = node.child_by_field_name("left");
            let right = node.child_by_field_name("right");
            if let (Some(l), Some(r)) = (left, right) {
                if r.kind() == "identifier" && tracked.contains(text(l, source)) {
                    tracked.insert(text(r, source));
                }
            }
        }
    });

    let mut declared = HashSet::new();
    let mut safe = true;
    visit(body, &mut |node| {
        if node.kind() != "identifier" || !tracked.contains(text(node, source)) {
            return;
        }
        match classify_mention(node, source, &tracked, read_only) {
            Mention::Declaration => {
                declared.insert(text(node, source));
            }
            Mention::Safe => {}
            Mention::Unsafe => safe = false,
        }
    });

    if !safe {
        return false;
    }
    if tracked.iter().all(|n| declared.contains(n)) {
        return true;
    }
    // Only the variable itself is undeclared, so it may be a parameter.
    let only_var_undeclared = tracked.iter().all(|n| *n == name || declared.contains(n));
    only_var_undeclared && depth > 0 && callers_pass_literals(var, source, depth - 1)
}

fn classify_mention(
    id: Node,
    source: &str,
    tracked: &HashSet<&str>,
    read_only: Option<ReadOnlyCall>,
) -> Mention {
    // Climb through `*data` and `dataBuffer[100]` to reach the declaration.
    let mut child = id;
    let mut parent = id.parent();
    while let Some(p) = parent {
        if !matches!(p.kind(), "pointer_declarator" | "array_declarator") {
            break;
        }
        child = p;
        parent = p.parent();
    }
    let Some(parent) = parent else {
        return Mention::Unsafe;
    };

    match parent.kind() {
        // char *data;
        "declaration" => Mention::Declaration,
        // char dataBuffer[100] = "";
        "init_declarator" => {
            let value = parent.child_by_field_name("value");
            if parent.child_by_field_name("declarator") == Some(child)
                && value.is_some_and(is_literal)
            {
                Mention::Declaration
            } else {
                Mention::Unsafe
            }
        }
        // data = "hello";  data = dataBuffer;
        "assignment_expression" => {
            let left = parent.child_by_field_name("left");
            let right = parent.child_by_field_name("right");
            match (left, right) {
                (Some(l), Some(r)) if l == id && (is_literal(r) || r.kind() == "identifier") => {
                    Mention::Safe
                }
                (Some(l), Some(r)) if r == id && tracked.contains(text(l, source)) => Mention::Safe,
                _ => Mention::Unsafe,
            }
        }
        // strcpy(data, "hello");  printf(data);  va_start(args, data);
        "argument_list" => {
            let Some(call) = parent.parent() else {
                return Mention::Unsafe;
            };
            let name = call
                .child_by_field_name("function")
                .map_or("", |f| text(f, source));
            let args = call_arguments(call);
            let position = args.iter().position(|a| *a == id);

            let is_format = format_arg_index(name).is_some_and(|i| position == Some(i as usize));
            let copies_literal = matches!(name, "strcpy" | "strcat" | "wcscpy" | "wcscat")
                && args.len() == 2
                && position == Some(0)
                && is_literal(args[1]);
            let starts_varargs = name == "va_start" && position == Some(1);
            let read_only_call = read_only.is_some_and(|r| {
                r.name == name
                    && (position == Some(r.index)
                        || position.is_some_and(|p| r.variadic_from.is_some_and(|v| p >= v)))
            });

            if is_format || copies_literal || starts_varargs || read_only_call {
                Mention::Safe
            } else {
                Mention::Unsafe
            }
        }
        _ => Mention::Unsafe,
    }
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

fn is_literal(node: Node) -> bool {
    matches!(
        node.kind(),
        "string_literal" | "concatenated_string" | "null"
    )
}

fn text<'a>(node: Node, source: &'a str) -> &'a str {
    node.utf8_text(source.as_bytes()).unwrap_or("")
}

fn visit<'a>(node: Node<'a>, f: &mut impl FnMut(Node<'a>)) {
    f(node);
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        visit(child, f);
    }
}
