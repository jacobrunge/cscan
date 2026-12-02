use anyhow::{Context, Result};
use serde::Serialize;
use tree_sitter::{Node, Parser};

use crate::rules::{Severity, classify, has_non_literal_format, has_unbounded_scanf};

#[derive(Debug, Serialize)]
pub struct Finding {
    pub path: String,
    pub line: usize,
    pub cwe: u32,
    pub function: String,
    pub message: String,
    pub severity: Severity,
    pub enclosing_function: Option<String>,
}

fn enclosing_function(node: Node, source: &str) -> Option<String> {
    let mut current = node.parent();
    while let Some(n) = current {
        if n.kind() == "function_definition" {
            let mut declarator = n.child_by_field_name("declarator")?;
            while declarator.kind() != "identifier" {
                declarator = declarator.child_by_field_name("declarator")?;
            }
            return Some(declarator.utf8_text(source.as_bytes()).ok()?.to_string());
        }
        current = n.parent();
    }
    None
}

fn walk(node: Node, source: &str, path: &str, findings: &mut Vec<Finding>) {
    if node.kind() == "call_expression" {
        let function = node.child_by_field_name("function").unwrap();
        let name = function.utf8_text(source.as_bytes()).unwrap();

        let mut matches = Vec::new();
        if let Some((severity, cwe)) = classify(name) {
            matches.push((severity, cwe, format!("call to {}", name)));
        }
        if has_non_literal_format(node, name, source) {
            let message = format!("non-literal format string in call to {}", name);
            matches.push((Severity::High, 134, message));
        }
        if has_unbounded_scanf(node, name, source) {
            matches.push((
                Severity::High,
                120,
                format!("unbounded %s in call to {}", name),
            ));
        }

        for (severity, cwe, message) in matches {
            findings.push(Finding {
                path: path.to_string(),
                line: node.start_position().row + 1,
                cwe,
                function: name.to_string(),
                message,
                severity,
                enclosing_function: enclosing_function(node, source),
            });
        }
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        walk(child, source, path, findings);
    }
}

pub fn analyze(source: &str, path: &str) -> Result<Vec<Finding>> {
    let mut parser = Parser::new();

    parser.set_language(&tree_sitter_c::LANGUAGE.into())?;

    let tree = parser
        .parse(source, None)
        .context("Failed to parse source code")?;

    let mut findings = Vec::new();
    walk(tree.root_node(), source, path, &mut findings);
    Ok(findings)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_strcpy() {
        let source = "void f(char *a, char *b) {strcpy(a, b); }";
        let findings = analyze(source, "test.c").unwrap();

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].function, "strcpy");
        assert_eq!(findings[0].line, 1);
        assert_eq!(findings[0].severity, Severity::High);
        assert_eq!(findings[0].cwe, 120);
    }
    #[test]
    fn ignores_safe_calls() {
        let source = r#"void f(char *a) { printf("%s", a);
        puts(a); }"#;

        let findings = analyze(source, "test.c").unwrap();

        assert!(findings.is_empty());
    }

    #[test]
    fn ignores_comments_and_strings() {
        let source = r#"/* Never use strcpy */
        void f(void) { 
        const char *msg = "gets is unsafe"; }"#;

        let findings = analyze(source, "test.c").unwrap();
        assert!(findings.is_empty());
    }

    #[test]
    fn finds_nested_calls() {
        let source = r#"void f(char *a, char *b) {
         strcpy(a, gets(b)); 
         }"#;

        let findings = analyze(source, "test.c").unwrap();
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].function, "strcpy");
        assert_eq!(findings[1].function, "gets");
    }

    #[test]
    fn gets_is_critical() {
        let source = "void f(char *buf) { gets(buf); }";
        let findings = analyze(source, "test.c").unwrap();

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].function, "gets");
        assert_eq!(findings[0].severity, Severity::Critical);
        assert_eq!(findings[0].cwe, 242);
    }
    #[test]
    fn flags_non_literal_format_string() {
        let source = "void f(char *input) { printf(input); }";
        let findings = analyze(source, "test.c").unwrap();

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].function, "printf");
        assert_eq!(findings[0].severity, Severity::High);
        assert_eq!(findings[0].cwe, 134);
    }

    #[test]
    fn allows_literal_format_string() {
        let source = r#"void f(char *input) { printf("%s", input); }"#;
        let findings = analyze(source, "test.c").unwrap();

        assert!(findings.is_empty());
    }

    #[test]
    fn sprintf_with_variable_format() {
        let source = "void f (char *buf, char *input) {
        sprintf(buf,input); }";
        let findings = analyze(source, "test.c").unwrap();

        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].function, "sprintf");
        assert_eq!(findings[0].severity, Severity::High);
        assert_eq!(findings[0].cwe, 120);
        assert_eq!(findings[1].cwe, 134);
    }

    #[test]
    fn check_fprintf_expected_arg() {
        let source = "void f(char *input) {
        fprintf(stderr, input); }";
        let findings = analyze(source, "test.c").unwrap();

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].function, "fprintf");
        assert_eq!(findings[0].cwe, 134);
    }

    #[test]
    fn allows_fprintf_literal_format() {
        let source = r#"void f(char *input) {
        fprintf(stderr, "hello"); }"#;
        let findings = analyze(source, "test.c").unwrap();

        assert!(findings.is_empty());
    }

    #[test]
    fn allows_comment_before_format() {
        let source = r#"void f(char *input) {
        printf(/* greeting */ "hi");"#;
        let findings = analyze(source, "test.c").unwrap();

        assert!(findings.is_empty());
    }

    #[test]
    fn flags_unbounded_scanf() {
        let source = r#"void f(char *buf) { scanf("%s", buf); }"#;
        let findings = analyze(source, "test.c").unwrap();

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].cwe, 120);
        assert_eq!(findings[0].function, "scanf");
    }

    #[test]
    fn allows_bounded_scanf() {
        let source = r#"void f(char *buf) {scanf("%63s", buf);}"#;
        let findings = analyze(source, "test.c").unwrap();

        assert!(findings.is_empty());
    }

    #[test]
    fn flags_unbounded_sscanf() {
        let source = r#"void f(char *in, char *buf) { sscanf(in, "%d %s", buf); }"#;
        let findings = analyze(source, "test.c").unwrap();

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].function, "sscanf");
        assert_eq!(findings[0].cwe, 120);
    }

    #[test]
    fn records_enclosing_function() {
        let source = "void bad(char *b) { gets(b); }";
        let findings = analyze(source, "test.c").unwrap();

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].enclosing_function, Some("bad".to_string()));
    }

    #[test]
    fn records_enclosing_function_with_pointer_return() {
        let source = "char *get_name(char *b) { return gets(b); }";
        let findings = analyze(source, "test.c").unwrap();

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].enclosing_function, Some("get_name".to_string()));
    }

    #[test]
    fn flags_vprintf_variable_format() {
        let source = "void f(char *fmt, va_list args) { vprintf(fmt, args); }";
        let findings = analyze(source, "test.c").unwrap();

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].function, "vprintf");
        assert_eq!(findings[0].cwe, 134);
    }

    #[test]
    fn flags_vfprintf_variable_format() {
        let source = "void f(char *fmt, va_list args) { vfprintf(stderr, fmt, args); }";
        let findings = analyze(source, "test.c").unwrap();

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].function, "vfprintf");
        assert_eq!(findings[0].cwe, 134);
    }

    #[test]
    fn allows_wide_literal_format() {
        let source = r#"void f(wchar_t *name) { wprintf(L"%s", name); }"#;
        let findings = analyze(source, "test.c").unwrap();

        assert!(findings.is_empty());
    }

    #[test]
    fn allows_variable_holding_only_literals() {
        let source = r#"void f(void) { char *data; data = "hello"; printf(data); }"#;
        let findings = analyze(source, "test.c").unwrap();

        assert!(findings.is_empty());
    }

    #[test]
    fn allows_buffer_filled_with_literal() {
        let source = r#"void f(void) {
            char *data;
            char buf[100] = "";
            data = buf;
            strcpy(data, "fixedstringtest");
            printf(data);
        }"#;
        let findings = analyze(source, "test.c").unwrap();

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].cwe, 120);
    }

    #[test]
    fn flags_buffer_filled_from_input() {
        let source = r#"void f(void) {
            char *data;
            char buf[100] = "";
            data = buf;
            fgets(data, 100, stdin);
            printf(data);
        }"#;
        let findings = analyze(source, "test.c").unwrap();

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].cwe, 134);
    }

    #[test]
    fn flags_input_written_through_alias() {
        let source = r#"void f(void) {
            char *data;
            char buf[100] = "";
            data = buf;
            fgets(buf, 100, stdin);
            printf(data);
        }"#;
        let findings = analyze(source, "test.c").unwrap();

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].cwe, 134);
    }

    #[test]
    fn allows_constant_passed_to_static_helper() {
        let source = r#"
            static void sink(char *data) { printf(data); }
            void f(void) { sink("hello"); }
        "#;
        let findings = analyze(source, "test.c").unwrap();

        assert!(findings.is_empty());
    }

    #[test]
    fn flags_non_static_helper() {
        let source = r#"
            void sink(char *data) { printf(data); }
            void f(void) { sink("hello"); }
        "#;
        let findings = analyze(source, "test.c").unwrap();

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].cwe, 134);
    }

    #[test]
    fn flags_helper_with_one_unsafe_caller() {
        let source = r#"
            static void sink(char *data) { printf(data); }
            void good(void) { sink("hello"); }
            void bad(void) {
                char buf[100] = "";
                fgets(buf, 100, stdin);
                sink(buf);
            }
        "#;
        let findings = analyze(source, "test.c").unwrap();

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].enclosing_function, Some("sink".to_string()));
    }

    #[test]
    fn flags_helper_called_through_pointer() {
        let source = r#"
            static void sink(char *data) { printf(data); }
            void f(void) { void (*p)(char *) = sink; p("hello"); }
        "#;
        let findings = analyze(source, "test.c").unwrap();

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].cwe, 134);
    }

    #[test]
    fn allows_constant_through_varargs_helper() {
        let source = r#"
            static void sink(char *data, ...) {
                va_list args;
                va_start(args, data);
                vprintf(data, args);
                va_end(args);
            }
            void f(void) {
                char *data;
                char buf[100] = "";
                data = buf;
                strcpy(data, "fixedstringtest");
                sink(data, data);
            }
        "#;
        let findings = analyze(source, "test.c").unwrap();

        assert!(findings.iter().all(|f| f.cwe != 134));
    }
}
