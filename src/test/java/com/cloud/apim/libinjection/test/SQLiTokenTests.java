package com.cloud.apim.libinjection.test;

import com.cloud.apim.libinjection.impl.*;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.junit.runners.Parameterized.Parameters;

import java.io.IOException;
import java.util.Collection;

import static org.junit.Assert.*;

@RunWith(Parameterized.class)
public class SQLiTokenTests {

    private final String testName;
    private final String input;
    private final String expected;

    public SQLiTokenTests(String testName, String input, String expected) {
        this.testName = testName;
        this.input = input;
        this.expected = expected;
    }

    @Parameters(name = "{0}")
    public static Collection<Object[]> data() throws IOException {
        return Fixtures.load("-tokens-");
    }

    @Test
    public void testSQLiTokens() {
        String inputValue = input != null ? input : "";
        String expectedValue = expected != null ? expected.trim() : "";

        SqliState state = new SqliState();
        LibInjectionSQLi.sqli_init(state, inputValue,
            LibInjectionSQLi.FLAG_QUOTE_NONE | LibInjectionSQLi.FLAG_SQL_ANSI);

        StringBuilder actual = new StringBuilder();
        while (LibInjectionSQLi.sqli_tokenize(state)) {
            if (actual.length() > 0) {
                actual.append("\n");
            }
            actual.append(printToken(state.current));
        }

        assertEquals("File: " + testName + "\nInput: " + inputValue,
            expectedValue, actual.toString().trim());
    }

    private String printToken(SqliToken t) {
        StringBuilder out = new StringBuilder();
        out.append(t.type);
        out.append(" ");

        switch (t.type) {
            case 's':
                out.append(printTokenString(t));
                break;
            case 'v':
                int vc = t.count;
                if (vc == 1) {
                    out.append("@");
                } else if (vc == 2) {
                    out.append("@@");
                }
                out.append(printTokenString(t));
                break;
            default:
                out.append(new String(t.val, 0, t.len));
        }

        return out.toString();
    }

    private String printTokenString(SqliToken t) {
        StringBuilder out = new StringBuilder();
        if (t.str_open != '\0') {
            out.append(t.str_open);
        }
        out.append(new String(t.val, 0, t.len));
        if (t.str_close != '\0') {
            out.append(t.str_close);
        }
        return out.toString();
    }
}
