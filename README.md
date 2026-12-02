# cscan
![cscan](https://github.com/jacobrunge/cscan/actions/workflows/cscan.yml/badge.svg)

A static analyzer written in Rust that scans C source code for memory-safety and format-string vulnerabilities. cscan parses each file into a syntax tree with [tree-sitter](https://tree-sitter.github.io/), reports dangerous function calls with their CWE ID and severity, and exits with a non-zero code so it can gate a CI pipeline.

## Example

```
$ cscan tests/fixtures
tests/fixtures/lib/subfolder.c:7: [High] CWE-120: call to strcat
tests/fixtures/vulnerable.c:7: [High] CWE-120: call to strcpy
tests/fixtures/vulnerable.c:8: [High] CWE-120: call to strcat
tests/fixtures/vulnerable.c:14: [High] CWE-120: call to vsprintf
tests/fixtures/vulnerable.c:14: [High] CWE-134: non-literal format string in call to vsprintf
tests/fixtures/vulnerable.c:25: [Critical] CWE-242: call to gets
tests/fixtures/vulnerable.c:26: [High] CWE-120: unbounded %s in call to scanf
tests/fixtures/vulnerable.c:27: [High] CWE-134: non-literal format string in call to printf
tests/fixtures/vulnerable.c:28: [High] CWE-120: call to strcpy
tests/fixtures/vulnerable.c:28: [Critical] CWE-242: call to gets
tests/fixtures/vulnerable.c:31: [High] CWE-120: call to sprintf
11 finding(s) in 3 file(s)
```

## What it detects

| CWE | Vulnerability | Functions | Severity |
|-----|---------------|-----------|----------|
| [CWE-242](https://cwe.mitre.org/data/definitions/242.html) | Use of inherently dangerous function | `gets` | Critical |
| [CWE-120](https://cwe.mitre.org/data/definitions/120.html) | Buffer copy without checking size of input | `strcpy`, `strcat`, `sprintf`, `vsprintf`, `scanf`, `fscanf`, `sscanf` | High |
| [CWE-134](https://cwe.mitre.org/data/definitions/134.html) | Use of externally controlled format string | `printf`, `fprintf`, `sprintf`, `snprintf`, `syslog`, the `v*` variants (`vprintf`, `vfprintf`, `vsprintf`, `vsnprintf`), and the wide-character variants (`wprintf`, `fwprintf`, `swprintf`, `vwprintf`, `vfwprintf`, `vswprintf`, `_vsnwprintf`) | High |

A single call can produce more than one finding. `sprintf(buf, input)` is reported as both a buffer overflow (CWE-120) and a format string vulnerability (CWE-134).

## How it works

1. **Collect files.** cscan walks the target path recursively and selects every `.c` and `.h` file.
2. **Parse.** Each file is parsed into a concrete syntax tree using the tree-sitter C grammar.
3. **Walk the tree.** A recursive traversal visits every `call_expression` node and reads the name of the called function.
4. **Apply rules.**
   - *Dangerous functions:* the name is matched against a table of functions that perform unbounded writes, each mapped to a CWE and severity.
   - *Format strings:* for each function in the `printf` family, cscan knows which argument holds the format string (index 0 for `printf`, 1 for `fprintf`, 2 for `snprintf`). If that argument is not a string literal, the call is flagged. Comments between arguments are skipped so they cannot shift the position.
   - *Constant tracking:* if the format is a local variable, cscan examines every mention of it (and of any buffer it points to) in the same function. If each one is a declaration, an assignment of a string literal, a `strcpy`/`strcat` of a literal, or another format-string read, the variable can only hold constant text and the call is not flagged. Anything else, such as `fgets(data, ...)`, is treated as untrusted, so this check removes false alarms without hiding real bugs.
   - *Following parameters into helpers:* if the format is a parameter of a `static` function, cscan finds every call to that function in the file and checks the argument each caller passes, using the same rules. The parameter counts as constant only if every caller passes constant text. A non-`static` function can be called from other files, and a function whose address is taken can be called through a pointer, so both stay flagged. Variadic helpers that only forward their `...` to a `v*printf` (and never read it with `va_arg`) are handled too.
   - *Unbounded reads:* for the `scanf` family, cscan reads the format string literal and flags any `%s` or `%[` conversion that has no field width.
5. **Report.** Each finding records its file, line, CWE, severity, and enclosing function. Findings are printed as text, JSON, or SARIF, and the process exits with code `1` if any were found.

## Evaluation

cscan was measured against the [NIST Juliet C/C++ 1.3](https://samate.nist.gov/SARD/test-suites/112) test suite. Each Juliet test case contains a vulnerable `bad` function and fixed `good` functions, so a finding inside `bad` is a true positive and a finding inside `good` is a false positive.

| CWE | Test cases | Detected | False alarms |
|-----|-----------:|---------:|-------------:|
| CWE-242 (dangerous function) | 18 | 18 (100%) | 0 (0%) |
| CWE-134 (format string) | 2,280 | 1,900 (83.3%) | 960 (42.1%) |

**Using the benchmark to improve coverage.** Juliet splits CWE-134 into 12 variants by sink function. The first evaluation detected only 380 cases (16.7%): cscan covered `printf` and `fprintf` but not the `v*` family (`vprintf`, `vfprintf`, `vsnprintf`) or the wide-character functions (`wprintf`, `fwprintf`, ...). Adding those variants raised detection to 83.3%. The remaining misses are the `snprintf` cases, which call it through a `SNPRINTF` macro that cscan cannot see without a preprocessor.

**Reducing false alarms with data flow.** Almost all false alarms come from Juliet's `goodG2B` cases, where `printf(data)` is called with `data` set to a constant string. Adding constant tracking within a function removed 360 of them, lowering the false-alarm rate from 83.3% to 67.5%. Following constants into `static` helper functions in the same file removed 580 more, lowering it to 42.1%. Detection stayed at 83.3% through both changes.

**Why false alarms remain.** The 960 remaining findings in `good` functions come from Juliet's data-flow variants that hide where a value came from: values passed between files, global variables, function pointers, return values, and values stored in structs, unions, or pointer-to-pointer variables. Following those would require whole-program analysis and alias tracking. cscan treats them as untrusted, which means a false alarm rather than a missed bug.

To reproduce:

```
cargo build --release
./target/release/cscan <juliet>/CWE134_Uncontrolled_Format_String --format json > results/cwe134.json
python scripts/evaluate_juliet.py <juliet>/CWE134_Uncontrolled_Format_String results/cwe134.json 134
```

`<juliet>` is the `C/testcases` folder of the extracted test suite. The same steps work for `CWE242_Use_of_Inherently_Dangerous_Function` with CWE `242`.

### Why a parser instead of grep?

A text search for `strcpy` also matches comments, string literals, and identifiers like `my_strcpy_wrapper`, so it produces false positives. Working on the syntax tree means cscan only reports real function calls. It also makes rules that depend on structure possible, such as checking whether a particular argument is a literal. That is something a regular expression cannot do reliably.

## Installation

Requires a [Rust toolchain](https://rustup.rs/).

```
git clone https://github.com/jacobrunge/cscan
cd cscan
cargo build --release
```

The binary is written to `target/release/cscan`.

## Usage

```
cscan <PATH> [--format <text|json|sarif>]
```

`PATH` can be a single file or a directory, which is scanned recursively.

```
cargo run -- tests/fixtures
cargo run -- tests/fixtures --format json
cargo run -- tests/fixtures --format sarif
```

JSON output is an array of findings:

```json
[
  {
    "path": "tests/fixtures/vulnerable.c",
    "line": 7,
    "cwe": 120,
    "function": "strcpy",
    "message": "call to strcpy",
    "severity": "High",
    "enclosing_function": "vulnerable_function"
  }
]
```

### Exit codes

| Code | Meaning |
|------|---------|
| `0` | Scan completed, no findings |
| `1` | Findings were reported |
| `2` | Error: invalid arguments, a path with no C files, or a file that could not be read |

## CI integration

The workflow in `.github/workflows/cscan.yml` runs on every push and pull request. It runs the test suite, builds cscan, scans the repository, and uploads the results as SARIF, so findings appear in the repo's **Security → Code scanning** tab and as annotations on pull requests.


## Testing

```
cargo test
```

Unit tests cover each rule, including the negative cases: names inside comments and strings, literal format strings, comments placed before the format argument, variables that only ever hold string literals, and constants passed into `static` helper functions (including the cases that must stay flagged: non-`static` helpers, helpers called through a pointer, and helpers with one unsafe caller). Example C programs in `tests/fixtures/` (`vulnerable.c`, `safe.c`) are used for end-to-end checks.

## Limitations

cscan is a syntactic analyzer, and it has the trade-offs that come with that:

- **Data flow stays within one file.** Constants are followed into `static` helpers one call level deep, but not across files, through globals, struct fields, or return values. A non-`static` helper is always flagged, even if every caller passes a constant.
- **No bounds reasoning.** `strcpy` is always flagged, even when the destination is provably large enough.
- **Indirect calls are missed.** Calls made through macros, function pointers, or wrapper functions are not detected.
- **No preprocessing.** `#include`s and macros are not expanded, so code hidden behind `#ifdef` is analyzed as written.

## Roadmap

- [x] SARIF output for GitHub code scanning
- [ ] Configuration file to enable or disable individual rules
- [ ] Inline suppression comments for accepted findings
- [x] Separate exit code for errors versus findings
- [x] Unbounded `scanf("%s")` rule
- [ ] More rules: `memcpy` size checks, unchecked `malloc`
- [x] Measure detection and false-alarm rates against the NIST Juliet C/C++ test suite
- [x] Intraprocedural constant tracking for format strings
- [x] Interprocedural constant tracking into `static` helpers in the same file
- [ ] Whole-program data flow across files, globals, and return values (the main remaining source of Juliet false alarms)
