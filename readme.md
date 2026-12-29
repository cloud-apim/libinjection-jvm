# libinjection-jvm

[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![Maven Central](https://img.shields.io/maven-central/v/com.cloud-apim/libinjection-jvm.svg)](https://search.maven.org/artifact/com.cloud-apim/libinjection-jvm)

Java port of [libinjection](https://github.com/libinjection/libinjection) - SQL / SQLI / XSS tokenizer parser analyzer for detecting injection attacks.

This is a faithful port of the C implementation to Java, maintaining the same detection capabilities and fingerprinting system.

## Features

- **SQLi Detection**: Detects SQL injection attempts using fingerprinting and pattern matching
- **XSS Detection**: Detects Cross-Site Scripting (XSS) attacks in HTML5 contexts
- **Multi-dialect Support**: Handles ANSI SQL and MySQL syntax differences
- **9359 Patterns**: Comprehensive database of known SQLi attack patterns
- **Zero Dependencies**: No external runtime dependencies (only JUnit for tests)
- **Java 8+**: Compatible with Java 8 and above

## Installation

### Maven

```xml
<dependency>
    <groupId>com.cloud-apim</groupId>
    <artifactId>libinjection-jvm</artifactId>
    <version>2.0.0</version>
</dependency>
```

### Gradle

```gradle
implementation 'com.cloud-apim:libinjection-jvm:2.0.0'
```

## Usage

### SQLi Detection

```java
import com.cloud.apim.libinjection.LibInjection;

public class Example {
    public static void main(String[] args) {
        String input = "-1' and 1=1 union/* foo */select load_file('/etc/passwd')--";
        
        boolean isSqli = LibInjection.isSQLi(input);
        
        if (isSqli) {
            System.out.println("SQLi detected!");
        }
    }
}
```

### XSS Detection

```java
import com.cloud.apim.libinjection.LibInjection;

public class Example {
    public static void main(String[] args) {
        String input = "<script>alert('xss')</script>";
        
        boolean isXss = LibInjection.isXSS(input);
        
        if (isXss) {
            System.out.println("XSS detected!");
        }
    }
}
```

### Detailed Result

`isSQLi` and `isXSS` return a boolean. Since libinjection 4.0, the parser can also report that it reached an invalid state, which means that the input has not been fully analyzed. In that case `isSQLi` and `isXSS` return `true`, so an input that cannot be analyzed is never reported as safe.

Use `sqli` and `xss` to tell the two cases apart:

```java
import com.cloud.apim.libinjection.InjectionResult;
import com.cloud.apim.libinjection.LibInjection;

InjectionResult result = LibInjection.xss(input);

switch (result) {
    case TRUE:  // XSS detected
    case ERROR: // the parser failed, do not consider the input as safe
        block();
        break;
    case FALSE: // nothing detected
        break;
}
```

## How It Works

### SQLi Detection

The library uses a multi-step approach to detect SQL injection:

1. **Tokenization**: The input is parsed into SQL tokens (keywords, operators, strings, numbers, etc.)
2. **Folding**: Tokens are reduced and normalized to create a simplified representation
3. **Fingerprinting**: A fingerprint pattern is generated from the token sequence
4. **Pattern Matching**: The fingerprint is compared against a database of known SQLi patterns
5. **Context Testing**: The input is tested in multiple contexts (no quotes, single quotes, double quotes)

Example fingerprints:
- `s&1UE` - String, logic operator, number, UNION, expression
- `1oc` - Number, operator, comment
- `1&1` - Number, logic operator, number

### XSS Detection

The XSS detector analyzes HTML5 contexts and identifies potentially dangerous patterns that could lead to script execution.

## Implementation Notes

This Java port intentionally follows the C implementation closely rather than using idiomatic Java patterns. This design choice:

- Makes it easier to track changes from the upstream C version
- Facilitates debugging by allowing direct comparison with the C code
- Maintains the same performance characteristics and behavior

## Building from Source

```bash
# Clone the repository
git clone https://github.com/cloud-apim/libinjection-jvm.git
cd libinjection-jvm

# Setup test data (required before running tests)
./setup.sh

# Build with Maven
mvn clean install

# Run tests
mvn test

# Generate sources and javadoc
mvn source:jar javadoc:jar
```

> **Note**: The `setup.sh` script clones libinjection and libinjection-go in `test-data`. Their test files are required to run the tokenizer, folding, SQLi, XSS and HTML5 parser tests. If you already have them, run `git pull` in both directories to get the latest test files.

## Version Information

The versions of this port are not the ones of the libinjection C library:

| libinjection-jvm | libinjection (C) |
|------------------|------------------|
| 2.0.0 | 4.0.3 |

### Changes in 2.0.0

Ported from libinjection 4.0.0 to 4.0.3:

- `InjectionResult` (`FALSE`, `TRUE`, `ERROR`) is the new result type of the parsers
- XSS: TAB, LF and CR are ignored in URL schemes, raw or encoded (`&#9;`, `&#13;`, `&Tab;`, `&NewLine;`...), as browsers do (GHSA-r97g-xfh2-h3jj)
- XSS: character references above 255 are no longer truncated to an ASCII letter
- SQLi: `LIKE (` is an operator when it follows an operand, and a function otherwise
- SQLi: all the MySQL charset introducers are known (`_utf8mb4`, `_utf16`, `_ucs2`...)

Fixed in the port, where it did not behave like the C version:

- XSS: character references were not fully decoded when they were not at the start of the value, so an encoded `javascript:` URL could be missed
- XSS: a character above 255 in a hexadecimal character reference (`&#x€`) threw an `ArrayIndexOutOfBoundsException`
- XSS: a null character is a separator between attributes
- SQLi: control characters between two tokens are skipped
- SQLi: null characters in numbers, variables and words are handled like in the C version
- SQLi: a right brace is folded after a keyword or an operator

Other improvements, with the same results:

- SQLi: long inputs are analyzed faster

### Migrating from 1.x

- `LibInjection.isSQLi` and `LibInjection.isXSS` have the same signature: no change is needed. More inputs are detected, and a few are no longer detected.
- In the `impl` package, `libinjection_is_sqli`, `libinjection_is_xss` and `libinjection_xss` return an `InjectionResult` instead of a boolean, and `libinjection_h5_next` returns one instead of an int. Handle `ERROR` like `TRUE`, or use `isSuspicious()`.
- `SqliResult` has a new `result` field. `isSqli` and `fingerprint` are still there.

## Performance Considerations

- **Zero allocation**: The detection process minimizes object allocation
- **Fast pattern matching**: Uses binary search for keyword lookup
- **Efficient tokenization**: Single-pass parsing with minimal backtracking
- **Thread-safe**: All public methods are stateless and thread-safe

## Comparison with C Implementation

| Feature | C Version | Java Version |
|---------|-----------|--------------|
| SQLi Detection | ✅ | ✅ |
| XSS Detection | ✅ | ✅ |
| Fingerprint Database | 9359 patterns | 9359 patterns |
| Multi-context Testing | ✅ | ✅ |
| MySQL/ANSI Support | ✅ | ✅ |
| Dependencies | None | None (runtime) |

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

When contributing:
1. Maintain compatibility with the C implementation
2. Add tests for new features
3. Follow the existing code style (C-like, not idiomatic Java)
4. Update documentation as needed

## License

This project is licensed under the Apache License 2.0 - see the [LICENSE](../COPYING) file for details.

The original libinjection C library is:
- Copyright (c) 2012-2016 Nick Galbreath
- Licensed under BSD 3-Clause License

## Credits

- **Original Author**: [Nick Galbreath](https://github.com/client9) - C implementation
- **Java Port**: [Mathieu Ancelin](https://github.com/mathieuancelin) - Cloud APIM

## Links

- **Original C Library**: https://github.com/libinjection/libinjection
- **Issue Tracker**: https://github.com/cloud-apim/libinjection-jvm/issues
- **Maven Central**: https://search.maven.org/artifact/com.cloud-apim/libinjection-jvm

## Related Projects

- [libinjection (C)](https://github.com/libinjection/libinjection) - Original C implementation
- [libinjection-php](https://github.com/libinjection/libinjection/tree/main/php) - PHP extension
- [libinjection-python](https://github.com/libinjection/libinjection/tree/main/python) - Python bindings
- [libinjection-lua](https://github.com/libinjection/libinjection/tree/main/lua) - Lua bindings

## Support

For questions, issues, or feature requests, please use the [GitHub Issues](https://github.com/cloud-apim/libinjection-jvm/issues) page.
