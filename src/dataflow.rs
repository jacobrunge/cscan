use std::collections::HashSet;

use tree_sitter::Node;

use crate::rules::format_arg_index;

enum Mention {
    Declaration,
    Safe,
    Unsafe,
}

/// A function already shown to only read the argument at `index`. If it
/// takes `...` and never calls `va_arg`, its variadic arguments (from
/// position `variadic_from`) are only forwarded to a `v*printf` as well.
#[derive(Clone, Copy)]
struct ReadOnlyCall<'a> {
    name: &'a str,
    index: usize,
    variadic_from: Option<usize>,
}

/// Returns true if the variable `var` can only hold string-literal content.
/// Looks inside its function and, for a parameter of a `static` function,
/// at every caller in the same file.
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

/// Returns true if `var` is a parameter of a `static` function and every
/// call to that function in the file passes constant content for it.
fn callers_pass_literals(var: Node, source: &str, depth: u32) -> bool {
    let Some(function) = enclosing_definition(var) else {
        return false;
    };
    if !is_static(function, source) {
        return false;
    }
    let Some(declarator) = function_declarator(function) else {
        return false;
    };
    let Some(function_name) = declarator
        .child_by_field_name("declarator")
        .map(|n| text(n, source))
    else {
        return false;
    };
    let Some(index) = parameter_index(declarator, text(var, source), source) else {
        return false;
    };
    let read_only = ReadOnlyCall {
        name: function_name,
        index,
        variadic_from: read_only_variadic_position(function, declarator, source),
    };

    let mut root = function;
    while let Some(p) = root.parent() {
        root = p;
    }

    let mut calls = 0;
    let mut safe = true;
    visit(root, &mut |node| {
        if node.kind() != "identifier" || text(node, source) != function_name {
            return;
        }
        let Some(parent) = node.parent() else {
            return;
        };
        // The definition itself, or a prototype.
        if parent.kind() == "function_declarator" {
            return;
        }
        // Any use other than a direct call (such as taking its address)
        // means callers we cannot see.
        if parent.kind() != "call_expression" {
            safe = false;
            return;
        }
        calls += 1;
        let ok = match call_arguments(parent).get(index) {
            Some(arg) if is_literal(*arg) => true,
            Some(arg) if arg.kind() == "identifier" => {
                check_variable(*arg, source, Some(read_only), depth)
            }
            _ => false,
        };
        if !ok {
            safe = false;
        }
    });
    calls > 0 && safe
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

fn call_arguments(call: Node) -> Vec<Node> {
    let Some(arguments) = call.child_by_field_name("arguments") else {
        return Vec::new();
    };
    let mut cursor = arguments.walk();
    arguments
        .named_children(&mut cursor)
        .filter(|n| n.kind() != "comment")
        .collect()
}

fn enclosing_definition(node: Node) -> Option<Node> {
    let mut current = node.parent();
    while let Some(n) = current {
        if n.kind() == "function_definition" {
            return Some(n);
        }
        current = n.parent();
    }
    None
}

fn enclosing_body(node: Node) -> Option<Node> {
    enclosing_definition(node)?.child_by_field_name("body")
}

fn is_static(function: Node, source: &str) -> bool {
    let mut cursor = function.walk();
    let is_static = function
        .children(&mut cursor)
        .any(|c| c.kind() == "storage_class_specifier" && text(c, source) == "static");
    is_static
}

/// Peels `*name(...)` layers down to the `function_declarator`.
fn function_declarator(function: Node) -> Option<Node> {
    let mut declarator = function.child_by_field_name("declarator")?;
    while declarator.kind() != "function_declarator" {
        declarator = declarator.child_by_field_name("declarator")?;
    }
    Some(declarator)
}

fn parameter_index(declarator: Node, name: &str, source: &str) -> Option<usize> {
    let parameters = declarator.child_by_field_name("parameters")?;
    let mut cursor = parameters.walk();
    let declarations: Vec<Node> = parameters
        .named_children(&mut cursor)
        .filter(|n| n.kind() == "parameter_declaration")
        .collect();
    declarations.iter().position(|p| {
        let mut d = p.child_by_field_name("declarator");
        while let Some(n) = d {
            if n.kind() == "identifier" {
                return text(n, source) == name;
            }
            d = n.child_by_field_name("declarator");
        }
        false
    })
}

/// Position where `...` starts, if the function never reads it with `va_arg`.
fn read_only_variadic_position(function: Node, declarator: Node, source: &str) -> Option<usize> {
    let parameters = declarator.child_by_field_name("parameters")?;
    let mut cursor = parameters.walk();
    let params: Vec<Node> = parameters.named_children(&mut cursor).collect();
    if !params.iter().any(|p| p.kind() == "variadic_parameter") {
        return None;
    }
    let mut reads_va_arg = false;
    visit(function, &mut |node| {
        if node.kind() == "identifier" && text(node, source) == "va_arg" {
            reads_va_arg = true;
        }
    });
    if reads_va_arg {
        return None;
    }
    Some(
        params
            .iter()
            .filter(|p| p.kind() == "parameter_declaration")
            .count(),
    )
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
